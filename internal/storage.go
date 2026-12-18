package app

import (
	"context"
	"fmt"
	"time"

	"github.com/pfisterer/cloud-self-service-golib/token"
	"github.com/pfisterer/cloud-self-service-golib/tokengorm"
	"go.uber.org/zap"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

const ApiTokenPrefix = "dynz_token_"

// Zone is one owner's claim on a DNS zone. A zone with several owners has one
// row per owner, each with their own TSIG key in PowerDNS.
//
// The fields are spelled out rather than embedding gorm.Model, and that is the
// point: gorm.Model carries a DeletedAt, and a single such field turns every
// delete in this table into a soft delete. Nobody decided that — PolicyRule and
// DelegationPolicy below declare their own fields, have no DeletedAt, and are
// deleted for real, so the same file had two behaviours and no reason for
// either. Soft delete also does not fit what this table is: the zone it names is
// gone from PowerDNS the moment it is deleted, so a row that outlives it
// describes something that no longer exists, keeps its owner's e-mail address,
// and is invisible to the application while plainly visible to anything reading
// the database directly.
//
// Two fields that were here are gone, and both were measured before they went
// (see dropUnusedZoneColumns): RequiresRefreshAt was declared in January and
// never written by anything — 0 of 102 production rows carried a value — while
// UpdatedAt was maintained by GORM and said nothing, because a zone row is
// written once and never touched again: 0 of those 102 rows had an UpdatedAt
// later than their CreatedAt. Record changes happen in PowerDNS and never reach
// this table.
//
// What RequiresRefreshAt was reaching for is already recorded, one system over:
// every SOA in PowerDNS carries a YYYYMMDDnn serial, so "when did this zone last
// change" is a substring of a record we already keep.
type Zone struct {
	ID        uint      `gorm:"primaryKey" json:"-"`
	CreatedAt time.Time `json:"-"`
	Zone      string    `gorm:"primaryKey" json:"domain"`
	Username  string    `gorm:"index" json:"user"`
	// Creator marks the owner who created the zone, as opposed to one who joined it or was added. Exactly one row per zone carries it. Sharing hands out co-ownership, not the zone: only the creator (or a super admin) may delete the zone, remove other owners or rotate their keys — a co-owner may leave and rotate their own key. Rows from before this column get the earliest owner as creator, see backfillZoneCreators.
	Creator bool `gorm:"not null;default:false" json:"-"`
	// Via names the group share (group:<id> or group:<id>#<relation>, see ZoneGroupShare) this row exists through; empty for an owner in their own right (creator, joined, added by address). A row with Via is kept in step with the person's groups (syncGroupAccess): it appears when they are in the group and goes when they leave it or the share is removed. Added via GORM AutoMigrate (new column, default '' = every existing row is an owner in their own right).
	Via string `gorm:"type:varchar(255);not null;default:''" json:"-"`
}

// PolicyRule represents a DNS policy rule.
type PolicyRule struct {
	// GORM field tags are usually preferred for primary keys
	ID          int64  `gorm:"primaryKey" json:"id"`
	ZonePattern string `gorm:"type:varchar(255);not null" json:"zone_pattern"`
	ZoneSoa     string `gorm:"type:varchar(255);not null" json:"zone_soa"`
	// TargetUserFilter: comma-separated e-mail addresses, *-patterns (*@dhbw.de) and role-provider tokens (user:<email>, group:<id>, group:<id>#<relation>); the rule applies to whoever matches any entry.
	TargetUserFilter string `gorm:"type:varchar(255);not null" json:"target_user_filter"`
	// AllowSubdomains lets owners of a matched zone also create/manage delegated
	// subzones under it (e.g. sub.example.com under example.com). Added via GORM
	// AutoMigrate (new column, defaults to false).
	AllowSubdomains bool `gorm:"not null;default:false" json:"allow_subdomains"`
	// SharingAllowed lets owners of a matched zone share it with additional users
	// (and policy-entitled users auto-join). Off by default (opt-in per rule);
	// added via GORM AutoMigrate (new column, defaults to false -> backfills
	// existing rules to false, preserving the old single-owner behaviour).
	SharingAllowed bool `gorm:"not null;default:false" json:"sharing_allowed"`
	// PlatformSharingDisabled is the rule's kill switch for sharing its zones with a platform service (ZonePlatformShare, e.g. the Kubernetes service that writes the DNS records of a cluster). Off = allowed, which is the default: sharing with a platform service hands a key to a service the platform runs, not to another person, so it does not depend on SharingAllowed. Turning it on removes the existing platform shares of the rule's zones (prunePlatformShares). Added via GORM AutoMigrate (new column, defaults to false).
	PlatformSharingDisabled bool `gorm:"not null;default:false" json:"platform_sharing_disabled"`
	// Deprecated keeps a rule for the zones it already granted but offers no new ones: an existing zone that matches it stays covered (not orphaned, fully manageable, subzones below it if AllowSubdomains), but nobody can create or join a zone that only a deprecated rule covers. Used when a newer rule (e.g. %l next to %u) should be the only one handing out new zones. Added via GORM AutoMigrate (new column, defaults to false, so existing rules behave as before).
	Deprecated  bool      `gorm:"not null;default:false" json:"deprecated"`
	Description string    `gorm:"type:text;default:null" json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// DelegationPolicy grants a user (or wildcard filter) the right to manage
// PolicyRules whose ZoneSoa is at or below ZoneSuffix (zone + subdomains).
// Managed by super-admins only.
// The id, filter and timestamp are omitted when empty because non-admin
// callers get a REDUCED copy (zone suffix + description only, see
// DelegationsVisibleTo) — serializing their zero values would leak nothing,
// but "id": 0 and a year-one timestamp in the payload invite clients to rely
// on fields that are only real for super-admins.
type DelegationPolicy struct {
	ID               int64     `gorm:"primaryKey" json:"id,omitempty"`
	TargetUserFilter string    `gorm:"type:varchar(255);not null" json:"target_user_filter,omitempty"`
	ZoneSuffix       string    `gorm:"type:varchar(255);not null" json:"zone_suffix"`
	Description      string    `gorm:"type:text;default:null" json:"description,omitempty"`
	CreatedAt        time.Time `json:"created_at,omitzero"`
}

type Storage struct {
	db *gorm.DB
	// Tokens issues and checks this service's API tokens. Only the prefix and
	// the table are ours; the credential logic is shared.
	Tokens *token.Service
}

// NewStorage connects to the database and migrates it. A networked database (postgres, mysql) that is not reachable yet is waited for up to a minute, with every failed attempt logged at warn level when log is set (openDBWithRetry): since the NetworkPolicies a new pod is let through only a moment after it starts, so the first attempts can be refused although nothing is wrong. Wrong credentials, a missing database and a sqlite file that cannot be opened are not waited for, since waiting does not fix them.
func NewStorage(dbType string, connectionString string, log *zap.SugaredLogger) (*Storage, error) {
	var dialector gorm.Dialector

	switch dbType {
	case "sqlite":
		dialector = sqlite.Open(connectionString)
	case "postgres":
		dialector = postgres.Open(connectionString)
	case "mysql":
		dialector = mysql.Open(connectionString)
	default:
		return nil, fmt.Errorf("storage.NewStorage: Unsupported database type: %s", dbType)
	}

	db, err := openDBWithRetry(context.Background(), dbStartupPolicy, log, dialector, nil)
	if err != nil {
		return nil, fmt.Errorf("storage.NewStorage: Failed to connect to %s database: %w", dbType, err)
	}

	// Cap how many connections this service may hold open.
	//
	// GORM has no pool of its own — the driver hands gorm.Open a plain *sql.DB, so
	// the pool is database/sql's, and its default for MaxOpenConns is UNLIMITED.
	// Gin runs one goroutine per request and nothing here bounds concurrency, so a
	// burst or a hot loop could open as many connections as there are in-flight
	// requests.
	//
	// That matters because this is a single shared Postgres with max_connections
	// 100 (3 reserved), and PowerDNS reads its zones from it: exhausting the
	// instance would not read as "the API is slow", it would read as "DNS stopped
	// answering". Three services at 10 each leaves the rest of the cluster ample
	// room, and 10 is far above anything measured (the idle floor is 2).
	//
	// MaxIdleConns is raised from the default 2 so a handful of concurrent
	// requests does not pay for a new connection each.
	//
	// Deliberately NOT setting ConnMaxLifetime: the usual Kubernetes argument for
	// it — stale connections after a Postgres restart or a service-IP change — is
	// already handled by pgx, whose ResetSession discards closed connections and
	// pings any that sat idle for more than a second before reuse.
	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("storage.NewStorage: Failed to reach the underlying sql.DB: %w", err)
	}
	sqlDB.SetMaxOpenConns(10)
	sqlDB.SetMaxIdleConns(5)

	err = db.AutoMigrate(&Zone{}, &PolicyRule{}, &DelegationPolicy{}, &ZoneEvent{}, &ZoneGroupShare{}, &ZonePlatformShare{})
	if err != nil {
		return nil, fmt.Errorf("storage.NewStorage: Failed to auto-migrate database: %w", err)
	}

	if err := dropSoftDelete(db); err != nil {
		return nil, fmt.Errorf("storage.NewStorage: %w", err)
	}

	if err := backfillZoneCreators(db); err != nil {
		return nil, fmt.Errorf("storage.NewStorage: %w", err)
	}

	// Both of these run BEFORE anything can insert a row, and that is not an
	// accident: a column the model no longer declares is invisible to GORM, so
	// if it were NOT NULL without a default, the first insert after startup
	// would fail on a column nothing in the code knows about.
	if err := dropUnusedZoneColumns(db); err != nil {
		return nil, fmt.Errorf("storage.NewStorage: %w", err)
	}

	// Separate from AutoMigrate above because it is not one: the tokens table
	// still had its owner column named `username`, and AutoMigrate does not
	// rename. NewService performs it.
	tokens, err := tokengorm.NewService(ApiTokenPrefix, db)
	if err != nil {
		return nil, fmt.Errorf("storage.NewStorage: %w", err)
	}

	return &Storage{db: db, Tokens: tokens}, nil
}

func (storage *Storage) GetAllZones(ctx context.Context, ch chan<- Zone) error {
	defer close(ch)

	batchSize := 100
	var zones []Zone
	result := storage.db.Model(&Zone{}).FindInBatches(&zones, batchSize, func(tx *gorm.DB, batch int) error {
		for _, domain := range zones {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case ch <- domain:
				// domain has been sent to the channel
			}
		}
		return nil
	})

	if result.Error != nil {
		return fmt.Errorf("storage.GetAllZones: failed to fetch all zones in batches: %w", result.Error)
	}
	return nil
}

func (storage *Storage) ListUserZones(user string) ([]Zone, error) {
	var zone []Zone
	if err := storage.db.Where("username = ?", user).Find(&zone).Error; err != nil {
		return nil, fmt.Errorf("storage.ListUserZones: Failed to list user ('%s') zones: %w", user, err)
	}
	return zone, nil
}

func (storage *Storage) ZoneExists(zone string) (bool, error) {
	var count int64
	var d Zone
	err := storage.db.Model(&d).Where("zone = ?", zone).Count(&count).Error

	if err != nil {
		return false, fmt.Errorf("storage.ZoneExists: Failed to get zone ('%s'): %w", zone, err)
	} else if count <= 0 {
		return false, nil
	}

	return true, nil
}

// ZoneExistsAnySpelling reports whether a zone is stored under its canonical name or under a spelling that differs only in case or a trailing dot — the forms PowerDNS treats as the same zone. Rows of the second kind predate canonical names.
func (storage *Storage) ZoneExistsAnySpelling(canonical string) (bool, error) {
	var count int64
	if err := storage.db.Model(&Zone{}).Where("LOWER(zone) IN ?", []string{canonical, canonical + "."}).Count(&count).Error; err != nil {
		return false, fmt.Errorf("storage.ZoneExistsAnySpelling: Failed to check zone ('%s'): %w", canonical, err)
	}
	return count > 0, nil
}

func (storage *Storage) GetZone(user string, zone string) (*Zone, error) {
	var d Zone

	// Check if the zone exists in the database to avoid warnings from gorm
	zoneExists, err := storage.ZoneExists(zone)
	if err != nil {
		return nil, fmt.Errorf("storage.GetZone: Failed to check if zone ('%s') exists: %w", zone, err)
	} else if !zoneExists {
		return nil, nil
	}

	// Get the zone from the database
	if err := storage.db.Where("username = ? AND zone = ?", user, zone).First(&d).Error; err != nil {
		return nil, fmt.Errorf("storage.GetZone: Failed to get zone ('%s') for user ('%s'): %w", zone, user, err)
	}
	return &d, nil
}

// CreateZone inserts one owner row for a zone; creator is true only for the person who created the zone, never for someone joining or being added. (It used to take a
// requiresRefreshAt argument for a column that was measured to be unused and
// dropped — see the Zone struct comment and dropUnusedZoneColumns.)
func (storage *Storage) CreateZone(user string, zone string, creator bool) (*Zone, error) {
	d := &Zone{
		Username: user,
		Zone:     zone,
		Creator:  creator,
	}
	if err := storage.db.Create(d).Error; err != nil {
		return nil, fmt.Errorf("storage.CreateZone: Failed to create zone ('%s') for user ('%s'): %w", zone, user, err)
	}
	return d, nil
}

// DeleteZone removes one owner row. When that was the creator's row (a super admin removed them, or a subtree revocation took them out of a subzone), the earliest remaining owner becomes the creator, so a zone with owners never ends up without one.
func (storage *Storage) DeleteZone(user string, zone string) error {
	return storage.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("username = ? AND zone = ?", user, zone).Delete(&Zone{}).Error; err != nil {
			return fmt.Errorf("storage.DeleteZone: Failed to delete zone ('%s') for user ('%s'): %w", zone, user, err)
		}
		if err := ensureZoneCreator(tx, zone); err != nil {
			return fmt.Errorf("storage.DeleteZone: %w", err)
		}
		return nil
	})
}

// ZoneCreator returns the creator of a zone, or "" when the zone has no rows.
func (storage *Storage) ZoneCreator(zone string) (string, error) {
	var rows []Zone
	if err := storage.db.Where("zone = ? AND creator = ?", zone, true).Limit(1).Find(&rows).Error; err != nil {
		return "", fmt.Errorf("storage.ZoneCreator: Failed to get the creator of zone ('%s'): %w", zone, err)
	}
	if len(rows) == 0 {
		return "", nil
	}
	return rows[0].Username, nil
}

// CountCreatedZones is how many zones `user` created (subzones included; zones shared with them or joined are not theirs in this sense).
func (storage *Storage) CountCreatedZones(user string) (int64, error) {
	var count int64
	if err := storage.db.Model(&Zone{}).Where("username = ? AND creator = ?", user, true).Count(&count).Error; err != nil {
		return 0, fmt.Errorf("storage.CountCreatedZones: Failed to count the zones of '%s': %w", user, err)
	}
	return count, nil
}

// IsZoneCreator reports whether `user` created `zone`.
func (storage *Storage) IsZoneCreator(user string, zone string) (bool, error) {
	var count int64
	if err := storage.db.Model(&Zone{}).Where("zone = ? AND username = ? AND creator = ?", zone, user, true).Count(&count).Error; err != nil {
		return false, fmt.Errorf("storage.IsZoneCreator: Failed to check creator ('%s') of zone ('%s'): %w", user, zone, err)
	}
	return count > 0, nil
}

// ---- Zone owners (a zone can have several owner rows, one per user) --------

// ListZoneOwners returns the usernames that manage (own) a zone.
func (storage *Storage) ListZoneOwners(zone string) ([]string, error) {
	var owners []string
	if err := storage.db.Model(&Zone{}).Where("zone = ?", zone).Distinct().Pluck("username", &owners).Error; err != nil {
		return nil, fmt.Errorf("storage.ListZoneOwners: Failed to list owners of zone ('%s'): %w", zone, err)
	}
	return owners, nil
}

// IsZoneOwner reports whether `user` manages `zone`.
func (storage *Storage) IsZoneOwner(user string, zone string) (bool, error) {
	var count int64
	if err := storage.db.Model(&Zone{}).Where("zone = ? AND username = ?", zone, user).Count(&count).Error; err != nil {
		return false, fmt.Errorf("storage.IsZoneOwner: Failed to check owner ('%s') of zone ('%s'): %w", user, zone, err)
	}
	return count > 0, nil
}

// CountZoneOwners returns how many users own a zone.
func (storage *Storage) CountZoneOwners(zone string) (int64, error) {
	var count int64
	if err := storage.db.Model(&Zone{}).Where("zone = ?", zone).Count(&count).Error; err != nil {
		return 0, fmt.Errorf("storage.CountZoneOwners: Failed to count owners of zone ('%s'): %w", zone, err)
	}
	return count, nil
}

// DeleteAllZoneOwners removes every owner row for a zone (used when the whole
// zone is deleted, as opposed to removing a single owner via DeleteZone).
func (storage *Storage) DeleteAllZoneOwners(zone string) error {
	if err := storage.db.Where("zone = ?", zone).Delete(&Zone{}).Error; err != nil {
		return fmt.Errorf("storage.DeleteAllZoneOwners: Failed to delete owners of zone ('%s'): %w", zone, err)
	}
	return nil
}

// --- CRUD Operations for PolicyRule ---

// PolicyCreate inserts a new PolicyRule into the database.
func (s *Storage) PolicyCreate(rule *PolicyRule) (*PolicyRule, error) {
	// Set creation timestamp manually if not using GORM's default fields
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now()
	}

	result := s.db.Create(rule)
	if result.Error != nil {
		// Handle potential unique constraint violation (e.g., if ZonePattern is marked unique)
		return nil, fmt.Errorf("storage.Create: Failed to create rule: %w", result.Error)
	}
	return rule, nil
}

// PolicyGetAll retrieves all PolicyRules from the database.
func (s *Storage) PolicyGetAll() ([]PolicyRule, error) {
	var rules []PolicyRule
	// Order by ID or Creation Time for consistent results
	result := s.db.Order("id asc").Find(&rules)
	if result.Error != nil {
		return nil, fmt.Errorf("storage.GetAll: Failed to retrieve rules: %w", result.Error)
	}
	return rules, nil
}

// PolicyGetByID retrieves a single PolicyRule by its ID.
func (s *Storage) PolicyGetByID(id int64) (*PolicyRule, error) {
	var rule PolicyRule
	result := s.db.First(&rule, id)

	if result.Error != nil {
		if result.Error == gorm.ErrRecordNotFound {
			return nil, gorm.ErrRecordNotFound // Return GORM's specific error for Not Found
		}
		return nil, fmt.Errorf("storage.GetByID: Failed to retrieve rule %d: %w", id, result.Error)
	}
	return &rule, nil
}

// PolicyUpdate modifies an existing PolicyRule.
// The rule parameter should contain the ID of the rule to update and the new values.
func (s *Storage) PolicyUpdate(rule *PolicyRule) (*PolicyRule, error) {
	// GORM will use the primary key (ID) of the struct to determine which record to update.
	// We use Select to specify only the fields we allow the user to modify. Listing a
	// field here also forces GORM to write its ZERO value (Updates skips zero fields of a
	// struct otherwise) — required for booleans like SharingAllowed/AllowSubdomains so
	// that toggling them OFF actually persists (SEC #9: sharing must be revocable).
	result := s.db.Model(rule).Select("ZonePattern", "ZoneSoa", "TargetUserFilter", "AllowSubdomains", "Description", "SharingAllowed", "PlatformSharingDisabled", "Deprecated").Updates(rule)

	if result.Error != nil {
		return nil, fmt.Errorf("storage.Update: Failed to update rule %d: %w", rule.ID, result.Error)
	}

	if result.RowsAffected == 0 {
		// Double check if the record was actually found and updated
		// Fetch the record again to return a complete, updated object (optional but safer)
		if _, err := s.PolicyGetByID(rule.ID); err != nil {
			if err == gorm.ErrRecordNotFound {
				return nil, gorm.ErrRecordNotFound
			}
			return nil, fmt.Errorf("storage.Update: Rule %d was not found after attempted update: %w", rule.ID, err)
		}
	}

	// Return the rule object, which now has the updated fields and original ID/timestamps.
	return rule, nil
}

// PolicyDelete removes a PolicyRule from the database by its ID.
func (s *Storage) PolicyDelete(id int64) error {
	// Delete the record matching the ID
	result := s.db.Delete(&PolicyRule{}, id)

	if result.Error != nil {
		return fmt.Errorf("storage.Delete: Failed to delete rule %d: %w", id, result.Error)
	}

	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound // Indicate that no record with that ID was found
	}

	return nil
}

// --- DelegationPolicy storage ---

func (s *Storage) DelegationCreate(d *DelegationPolicy) (*DelegationPolicy, error) {
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now()
	}
	if result := s.db.Create(d); result.Error != nil {
		return nil, fmt.Errorf("storage.DelegationCreate: %w", result.Error)
	}
	return d, nil
}

func (s *Storage) DelegationGetAll() ([]DelegationPolicy, error) {
	var ds []DelegationPolicy
	if result := s.db.Order("id asc").Find(&ds); result.Error != nil {
		return nil, fmt.Errorf("storage.DelegationGetAll: %w", result.Error)
	}
	return ds, nil
}

func (s *Storage) DelegationGetByID(id int64) (*DelegationPolicy, error) {
	var d DelegationPolicy
	if result := s.db.First(&d, id); result.Error != nil {
		if result.Error == gorm.ErrRecordNotFound {
			return nil, gorm.ErrRecordNotFound
		}
		return nil, fmt.Errorf("storage.DelegationGetByID: %w", result.Error)
	}
	return &d, nil
}

func (s *Storage) DelegationUpdate(d *DelegationPolicy) (*DelegationPolicy, error) {
	result := s.db.Model(d).Select("TargetUserFilter", "ZoneSuffix", "Description").Updates(d)
	if result.Error != nil {
		return nil, fmt.Errorf("storage.DelegationUpdate: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		if _, err := s.DelegationGetByID(d.ID); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func (s *Storage) DelegationDelete(id int64) error {
	result := s.db.Delete(&DelegationPolicy{}, id)
	if result.Error != nil {
		return fmt.Errorf("storage.DelegationDelete: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

// ListAllZones returns every stored zone (across all users).
func (s *Storage) ListAllZones() ([]Zone, error) {
	var zones []Zone
	if result := s.db.Order("zone asc").Find(&zones); result.Error != nil {
		return nil, fmt.Errorf("storage.ListAllZones: %w", result.Error)
	}
	return zones, nil
}

// GetZoneByName looks up a zone by its name (zone names are unique/primary key).
// Returns (nil, nil) if no such zone exists.
func (s *Storage) GetZoneByName(zone string) (*Zone, error) {
	var z Zone
	result := s.db.Where("zone = ?", zone).First(&z)
	if result.Error != nil {
		if result.Error == gorm.ErrRecordNotFound {
			return nil, nil
		}
		return nil, fmt.Errorf("storage.GetZoneByName: %w", result.Error)
	}
	return &z, nil
}
