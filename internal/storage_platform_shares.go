package app

import (
	"fmt"
	"time"

	"gorm.io/gorm/clause"
)

// ZonePlatformShare shares a zone with a platform service (PlatformService, e.g. the Kubernetes service writing the DNS records of a cluster): the service holds its own TSIG key of the zone for as long as the row exists. The service is NOT an owner — it gets no owner row, so it never shows up in owner lists, never counts as an owner (orphan check, last owner, limits), never inherits the zones below (no subtree) and can manage nothing. One row per zone and service.
type ZonePlatformShare struct {
	ID        uint      `gorm:"primaryKey" json:"-"`
	CreatedAt time.Time `json:"created_at"`
	Zone      string    `gorm:"type:varchar(255);not null;uniqueIndex:idx_zone_platform_share" json:"zone"`
	// Service is the id of the platform service (PlatformService.ID).
	Service string `gorm:"type:varchar(64);not null;uniqueIndex:idx_zone_platform_share" json:"service"`
	// Subject is the identity the service's key was created for, kept so the key can still be removed when the service has meanwhile been taken out of the configuration.
	Subject string `gorm:"type:varchar(255);not null" json:"-"`
	// SharedBy is who switched the share on, for the record.
	SharedBy string `gorm:"type:varchar(255);not null;default:''" json:"shared_by"`
}

// AddPlatformShare stores a platform share; sharing a zone with a service it is already shared with is a no-op.
func (s *Storage) AddPlatformShare(zone, service, subject, by string) error {
	share := &ZonePlatformShare{Zone: zone, Service: service, Subject: subject, SharedBy: by}
	if err := s.db.Clauses(clause.OnConflict{DoNothing: true}).Create(share).Error; err != nil {
		return fmt.Errorf("storage.AddPlatformShare: Failed to share zone ('%s') with ('%s'): %w", zone, service, err)
	}
	return nil
}

// GetPlatformShare returns the share of a zone with a service, nil if there is none.
func (s *Storage) GetPlatformShare(zone, service string) (*ZonePlatformShare, error) {
	var shares []ZonePlatformShare
	if err := s.db.Where("zone = ? AND service = ?", zone, service).Limit(1).Find(&shares).Error; err != nil {
		return nil, fmt.Errorf("storage.GetPlatformShare: Failed to read share of zone ('%s') with ('%s'): %w", zone, service, err)
	}
	if len(shares) == 0 {
		return nil, nil
	}
	return &shares[0], nil
}

// RemovePlatformShare deletes a platform share; reports whether there was one.
func (s *Storage) RemovePlatformShare(zone, service string) (bool, error) {
	res := s.db.Where("zone = ? AND service = ?", zone, service).Delete(&ZonePlatformShare{})
	if res.Error != nil {
		return false, fmt.Errorf("storage.RemovePlatformShare: Failed to remove share of zone ('%s') with ('%s'): %w", zone, service, res.Error)
	}
	return res.RowsAffected > 0, nil
}

// ListPlatformShares returns the platform shares of one zone, oldest first.
func (s *Storage) ListPlatformShares(zone string) ([]ZonePlatformShare, error) {
	var shares []ZonePlatformShare
	if err := s.db.Where("zone = ?", zone).Order("id").Find(&shares).Error; err != nil {
		return nil, fmt.Errorf("storage.ListPlatformShares: Failed to list shares of zone ('%s'): %w", zone, err)
	}
	return shares, nil
}

// ListPlatformSharesOfService returns the zones shared with one service, by zone name.
func (s *Storage) ListPlatformSharesOfService(service string) ([]ZonePlatformShare, error) {
	var shares []ZonePlatformShare
	if err := s.db.Where("service = ?", service).Order("zone").Find(&shares).Error; err != nil {
		return nil, fmt.Errorf("storage.ListPlatformSharesOfService: Failed to list shares with ('%s'): %w", service, err)
	}
	return shares, nil
}

// ListAllPlatformShares returns every platform share, oldest first.
func (s *Storage) ListAllPlatformShares() ([]ZonePlatformShare, error) {
	var shares []ZonePlatformShare
	if err := s.db.Order("id").Find(&shares).Error; err != nil {
		return nil, fmt.Errorf("storage.ListAllPlatformShares: %w", err)
	}
	return shares, nil
}

// DeletePlatformSharesOfZone removes every platform share of a zone (the zone is deleted; the keys go with the PowerDNS zone).
func (s *Storage) DeletePlatformSharesOfZone(zone string) error {
	if err := s.db.Where("zone = ?", zone).Delete(&ZonePlatformShare{}).Error; err != nil {
		return fmt.Errorf("storage.DeletePlatformSharesOfZone: Failed to remove shares of zone ('%s'): %w", zone, err)
	}
	return nil
}
