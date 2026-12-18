package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/joeig/go-powerdns/v3"
	"github.com/pfisterer/cloud-self-service-golib/msg"
)

// PlatformService is a service of the platform that zone owners can share a zone with (e.g. the Kubernetes service, which writes the DNS records of a cluster into a zone of the user). Owners switch the share on per zone; the service then holds its own TSIG key of that zone, fetched with its own token, until an owner switches it off again, which deletes the key. The service is never an owner: it reads the zones shared with it and its key, nothing else (platformServiceMiddleware).
//
// Configured with PLATFORM_SERVICES (a JSON list of {"id", "label_de", "label_en"}, optionally "subject"); the token of each service comes from PLATFORM_SERVICE_TOKEN_<ID> (id upper-cased, '-' as '_') and is provisioned into the token store at startup like the zone-events ingest token.
type PlatformService struct {
	// ID names the service in the API (PUT /v1/zones/{zone}/platform/{id}), e.g. "kaas".
	ID string `json:"id"`
	// Subject is the identity the service's token is issued to and its keys are named after; default <id>@platform. Always in the reserved domain @platform, so it can never be a person.
	Subject string `json:"subject"`
	// LabelDe and LabelEn are what the UI shows ("Kubernetes-Dienst" / "Kubernetes service").
	LabelDe string `json:"label_de"`
	LabelEn string `json:"label_en"`
	// Token is the service's API token (from PLATFORM_SERVICE_TOKEN_<ID>); empty revokes a previously provisioned one, the service then cannot sign in.
	Token string `json:"token,omitempty"`
}

// platformDomain is the reserved domain of service identities. No person signs in with it, and nobody can be added as an owner with it.
const platformDomain = "@platform"

var platformServiceIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}[a-z0-9]$`)

// isPlatformIdentity reports whether an identity is in the reserved service domain.
func isPlatformIdentity(identity string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(identity)), platformDomain)
}

// platformServiceTokenEnv is the variable the token of a service is read from.
func platformServiceTokenEnv(id string) string {
	return "PLATFORM_SERVICE_TOKEN_" + strings.ToUpper(strings.ReplaceAll(id, "-", "_"))
}

// parsePlatformServices reads PLATFORM_SERVICES and the tokens. tokenOf returns the value of a variable (os.Getenv in production, a map in tests).
func parsePlatformServices(raw string, tokenOf func(string) string, ingestSubject string) ([]PlatformService, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var services []PlatformService
	if err := json.Unmarshal([]byte(raw), &services); err != nil {
		return nil, fmt.Errorf("failed to parse PLATFORM_SERVICES: %w", err)
	}
	ids := map[string]bool{}
	subjects := map[string]bool{}
	for i := range services {
		s := &services[i]
		s.ID = strings.ToLower(strings.TrimSpace(s.ID))
		if !platformServiceIDPattern.MatchString(s.ID) {
			return nil, fmt.Errorf("PLATFORM_SERVICES: invalid id %q (lower-case letters, digits and '-', 2 to 32 characters)", s.ID)
		}
		if ids[s.ID] {
			return nil, fmt.Errorf("PLATFORM_SERVICES: id %q appears twice", s.ID)
		}
		ids[s.ID] = true
		s.Subject = strings.ToLower(strings.TrimSpace(s.Subject))
		if s.Subject == "" {
			s.Subject = s.ID + platformDomain
		}
		if !isPlatformIdentity(s.Subject) || len(s.Subject) <= len(platformDomain) {
			return nil, fmt.Errorf("PLATFORM_SERVICES: the subject of %q must end in %s", s.ID, platformDomain)
		}
		if subjects[s.Subject] {
			return nil, fmt.Errorf("PLATFORM_SERVICES: subject %q appears twice", s.Subject)
		}
		if strings.EqualFold(s.Subject, strings.TrimSpace(ingestSubject)) {
			return nil, fmt.Errorf("PLATFORM_SERVICES: the subject of %q is the zone-events ingest subject", s.ID)
		}
		subjects[s.Subject] = true
		if strings.TrimSpace(s.LabelDe) == "" || strings.TrimSpace(s.LabelEn) == "" {
			return nil, fmt.Errorf("PLATFORM_SERVICES: %q needs label_de and label_en", s.ID)
		}
		if s.Token != "" {
			return nil, fmt.Errorf("PLATFORM_SERVICES: the token of %q belongs in %s, not in the list", s.ID, platformServiceTokenEnv(s.ID))
		}
		s.Token = strings.TrimSpace(tokenOf(platformServiceTokenEnv(s.ID)))
	}
	return services, nil
}

// ReconcilePlatformServiceTokens makes the token store match the configured tokens of the platform services, at startup (see reconcileProvisionedToken): a set token is provisioned, a changed one replaces the old, an empty one revokes.
func ReconcilePlatformServiceTokens(storage *Storage, services []PlatformService) error {
	for _, s := range services {
		if err := reconcileProvisionedToken(storage, "platform-services", "the token of "+s.ID, s.Subject, s.Token, "platform service "+s.ID+" (provisioned from configuration at startup)"); err != nil {
			return err
		}
	}
	return nil
}

// platformService returns the configured service with this id, nil if there is none.
func (app *AppData) platformService(id string) *PlatformService {
	id = strings.ToLower(strings.TrimSpace(id))
	for i := range app.Config.PlatformServices {
		if app.Config.PlatformServices[i].ID == id {
			return &app.Config.PlatformServices[i]
		}
	}
	return nil
}

// platformServiceOf returns the service the caller is, nil for a person.
func (app *AppData) platformServiceOf(user *UserClaims) *PlatformService {
	if user == nil {
		return nil
	}
	identity := strings.ToLower(user.Identity())
	for i := range app.Config.PlatformServices {
		if app.Config.PlatformServices[i].Subject == identity {
			return &app.Config.PlatformServices[i]
		}
	}
	return nil
}

// platformServiceRoutes are the only routes a platform service may call (method + route pattern, as gin.Context.FullPath reports it): the zones shared with it, and one of them with its key.
var platformServiceRoutes = map[string]bool{
	"GET /v1/zones/":      true,
	"GET /v1/zones/:zone": true,
}

// platformServiceMiddleware confines the identities of the reserved domain @platform. A configured service may only read the zones shared with it (platformServiceRoutes); its token never expires, so anywhere else it would be a standing credential with whatever a policy rule happens to grant "*". Any other @platform identity is refused — e.g. the token of a service that was taken out of the configuration — except the zone-events ingest subject, which CombinedAuthMiddleware already confines to its own routes.
func platformServiceMiddleware(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		v, ok := c.Get(UserDataKey)
		if !ok {
			c.Next()
			return
		}
		user, ok := v.(*UserClaims)
		if !ok || user == nil || !isPlatformIdentity(user.Identity()) {
			c.Next()
			return
		}
		if ingest := strings.TrimSpace(app.Config.ZoneEvents.IngestSubject); ingest != "" && strings.EqualFold(user.Identity(), ingest) {
			c.Next()
			return
		}
		if app.platformServiceOf(user) == nil {
			app.Log.Warnf("An identity of the platform domain that is no configured service (%s) called %s %s, refusing", user.Identity(), c.Request.Method, c.Request.URL.Path)
			abortErr(c, http.StatusForbidden, msg.T("Dieser Plattformdienst ist nicht (mehr) eingerichtet.", "This platform service is not (or no longer) configured."))
			return
		}
		if !platformServiceRoutes[c.Request.Method+" "+c.FullPath()] {
			app.Log.Warnf("Platform service %s called %s %s, refusing", user.Identity(), c.Request.Method, c.Request.URL.Path)
			abortErr(c, http.StatusForbidden, msg.T("Ein Plattformdienst darf nur die mit ihm geteilten Zonen lesen.", "A platform service may only read the zones shared with it."))
			return
		}
		c.Next()
	}
}

// PlatformServiceInfo is what the UI needs to offer a service: its id and labels.
type PlatformServiceInfo struct {
	ID      string `json:"id"`
	LabelDe string `json:"label_de"`
	LabelEn string `json:"label_en"`
}

// PlatformServicesList lists the configured platform services.
func (app *AppData) PlatformServicesList() []PlatformServiceInfo {
	out := make([]PlatformServiceInfo, 0, len(app.Config.PlatformServices))
	for _, s := range app.Config.PlatformServices {
		out = append(out, PlatformServiceInfo{ID: s.ID, LabelDe: s.LabelDe, LabelEn: s.LabelEn})
	}
	return out
}

// zonePlatformSharingAllowed reports whether `zone` may be shared with a platform service: a rule must cover it (through its owners, as for sharing) and must not have switched it off. Unlike sharing with people it does not need sharing_allowed: the key goes to a service of the platform, not to another person, so a personal zone can be used with it too.
func (app *AppData) zonePlatformSharingAllowed(zone string) (bool, error) {
	def, err := app.zoneGoverningDef(zone)
	if err != nil {
		return false, err
	}
	return def != nil && def.PlatformSharingAllowed, nil
}

// zonePlatformServices returns the ids of the services a zone is shared with, sorted.
func (app *AppData) zonePlatformServices(zone string) ([]string, error) {
	shares, err := app.Storage.ListPlatformShares(zone)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(shares))
	for _, s := range shares {
		ids = append(ids, s.Service)
	}
	sort.Strings(ids)
	return ids, nil
}

// listPlatform is zonePlatformServices for the zone list: only for an owner, and a failure leaves the field empty rather than failing the list.
func (app *AppData) listPlatform(zone string, owner bool) []string {
	if !owner {
		return nil
	}
	ids, err := app.zonePlatformServices(zone)
	if err != nil {
		app.Log.Warnf("app.ZoneList: platform shares of %s: %v", zone, err)
		return nil
	}
	return ids
}

// ZoneAddPlatformShare shares `zone` with the platform service `serviceID`: the service gets its own TSIG key of the zone right away. Any owner of the zone (or a super admin) may — whoever may share it may also decide this — as long as the governing rule allows it. Idempotent.
func (app *AppData) ZoneAddPlatformShare(ctx context.Context, caller *UserClaims, zone, serviceID string) (int, any, error) {
	svc := app.platformService(serviceID)
	if svc == nil {
		return errorResult(http.StatusNotFound, msg.T("Diesen Plattformdienst gibt es nicht.", "There is no such platform service."), nil)
	}
	authority, err := app.zoneAuthorityOf(caller, zone)
	if err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Die Eigentümer der Zone ließen sich nicht prüfen.", "The owners of the zone could not be checked."), err)
	}
	if !authority.owner && !authority.superAdmin {
		return errorResult(http.StatusForbidden, msg.T("Kein Eigentümer dieser Zone.", "Not an owner of this zone."), nil)
	}
	if exists, err := app.Storage.ZoneExists(zone); err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Ob es die Zone gibt, ließ sich nicht prüfen.", "Whether the zone exists could not be checked."), err)
	} else if !exists {
		return errorResult(http.StatusNotFound, msg.T("Die Zone gibt es nicht.", "The zone does not exist."), nil)
	}
	allowed, err := app.zonePlatformSharingAllowed(zone)
	if err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Die Regeln ließen sich nicht auswerten.", "The rules could not be evaluated."), err)
	}
	if !allowed {
		return errorResult(http.StatusForbidden, msg.T("Die Regel dieser Zone erlaubt nicht, sie mit einem Plattformdienst zu teilen.", "The rule of this zone does not allow sharing it with a platform service."), nil)
	}
	if err := app.Storage.AddPlatformShare(zone, svc.ID, svc.Subject, caller.Identity()); err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Die Freigabe für den Plattformdienst ließ sich nicht speichern.", "The share with the platform service could not be saved."), err)
	}
	if err := app.addOwnerKey(ctx, zone, svc.Subject); err != nil {
		// Without its key the share is of no use to the service, and leaving the row would show a share that does not work.
		if _, rmErr := app.Storage.RemovePlatformShare(zone, svc.ID); rmErr != nil {
			app.Log.Errorf("app.ZoneAddPlatformShare: undoing the share of %s with %s: %v", zone, svc.ID, rmErr)
		}
		return errorResult(http.StatusInternalServerError, msg.T("Der Schlüssel für den Plattformdienst ließ sich nicht anlegen.", "The key for the platform service could not be created."), err)
	}
	app.Log.Infof("app.ZoneAddPlatformShare: %s shared %s with platform service %s", caller.Identity(), zone, svc.ID)
	return app.ownersResult(zone)
}

// ZoneRemovePlatformShare ends the share of `zone` with a platform service: its key is deleted and stops working at once. Any owner (or a super admin) may. Also works for a service that has meanwhile been taken out of the configuration.
func (app *AppData) ZoneRemovePlatformShare(ctx context.Context, caller *UserClaims, zone, serviceID string) (int, any, error) {
	serviceID = strings.ToLower(strings.TrimSpace(serviceID))
	authority, err := app.zoneAuthorityOf(caller, zone)
	if err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Die Eigentümer der Zone ließen sich nicht prüfen.", "The owners of the zone could not be checked."), err)
	}
	if !authority.owner && !authority.superAdmin {
		return errorResult(http.StatusForbidden, msg.T("Kein Eigentümer dieser Zone.", "Not an owner of this zone."), nil)
	}
	share, err := app.Storage.GetPlatformShare(zone, serviceID)
	if err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Die Freigabe für den Plattformdienst ließ sich nicht lesen.", "The share with the platform service could not be read."), err)
	}
	if share == nil {
		return errorResult(http.StatusNotFound, msg.T("Die Zone ist nicht mit diesem Plattformdienst geteilt.", "The zone is not shared with this platform service."), nil)
	}
	if err := app.removePlatformShare(ctx, *share); err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Die Freigabe für den Plattformdienst ließ sich nicht entfernen.", "The share with the platform service could not be removed."), err)
	}
	app.Log.Infof("app.ZoneRemovePlatformShare: %s stopped sharing %s with platform service %s", caller.Identity(), zone, serviceID)
	return app.ownersResult(zone)
}

// removePlatformShare deletes the key first and the row after: if the key cannot be deleted the share stays visible, so an owner sees that it is still there and can try again, instead of a key nobody knows of.
func (app *AppData) removePlatformShare(ctx context.Context, share ZonePlatformShare) error {
	if err := app.removeOwnerKey(ctx, share.Zone, share.Subject); err != nil && !isNotFoundErr(err) {
		return fmt.Errorf("deleting the key of %s on %s: %w", share.Service, share.Zone, err)
	}
	if _, err := app.Storage.RemovePlatformShare(share.Zone, share.Service); err != nil {
		return err
	}
	return nil
}

// isNotFoundErr reports whether PowerDNS said the key is not there (already gone), which for removing it is success.
func isNotFoundErr(err error) bool {
	var apiErr *powerdns.Error
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// prunePlatformShares removes the platform shares that no longer hold: of a service taken out of the configuration, of a zone that is gone, and of a zone whose rule has switched platform sharing off. Runs at startup and after every change of the rules; a zone no rule covers any more (orphaned) keeps its shares, as it keeps its owners — the fix for an orphan is usually the rule, not the zone.
func (app *AppData) prunePlatformShares(ctx context.Context) {
	shares, err := app.Storage.ListAllPlatformShares()
	if err != nil {
		app.Log.Errorf("platform-shares: %v", err)
		return
	}
	for _, share := range shares {
		reason := ""
		if app.platformService(share.Service) == nil {
			reason = "the service is no longer configured"
		} else if exists, err := app.Storage.ZoneExists(share.Zone); err != nil {
			app.Log.Warnf("platform-shares: %s: %v", share.Zone, err)
			continue
		} else if !exists {
			reason = "the zone is gone"
		} else if def, err := app.zoneGoverningDef(share.Zone); err != nil {
			app.Log.Warnf("platform-shares: %s: %v", share.Zone, err)
			continue
		} else if def != nil && !def.PlatformSharingAllowed {
			reason = "its rule switched platform sharing off"
		}
		if reason == "" {
			continue
		}
		if err := app.removePlatformShare(ctx, share); err != nil {
			app.Log.Warnf("platform-shares: removing the share of %s with %s (%s): %v", share.Zone, share.Service, reason, err)
			continue
		}
		app.Log.Infof("platform-shares: removed the share of %s with %s: %s", share.Zone, share.Service, reason)
	}
}

// prunePlatformSharesAfterRuleChange runs prunePlatformShares with a deadline of its own: the rule functions have no request context.
func (app *AppData) prunePlatformSharesAfterRuleChange() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	app.prunePlatformShares(ctx)
}

// platformZoneList is GET /v1/zones/ for a platform service: the zones shared with it.
func (app *AppData) platformZoneList(svc *PlatformService) ([]ZoneStatus, error) {
	shares, err := app.Storage.ListPlatformSharesOfService(svc.ID)
	if err != nil {
		return nil, err
	}
	out := make([]ZoneStatus, 0, len(shares))
	for _, s := range shares {
		out = append(out, ZoneStatus{Name: s.Zone, Exists: true})
	}
	return out, nil
}

// platformZoneGet is GET /v1/zones/{zone} for a platform service: the zone with the service's own key and the external-dns values, when the zone is shared with it. 404 when the zone is gone, 403 when it is not (or no longer) shared with the service — which is how the service notices that an owner switched the share off; a changed key in the answer means an owner rotated it.
func (app *AppData) platformZoneGet(ctx context.Context, svc *PlatformService, zone, externalDnsVersion string) (int, any, error) {
	exists, err := app.Storage.ZoneExists(zone)
	if err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Ob es die Zone gibt, ließ sich nicht prüfen.", "Whether the zone exists could not be checked."), err)
	}
	if !exists {
		return errorResult(http.StatusNotFound, msg.T("Die Zone gibt es nicht.", "The zone does not exist."), nil)
	}
	share, err := app.Storage.GetPlatformShare(zone, svc.ID)
	if err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Die Freigabe ließ sich nicht lesen.", "The share could not be read."), err)
	}
	if share == nil {
		return errorResult(http.StatusForbidden, msg.T("Die Zone ist nicht mit diesem Plattformdienst geteilt.", "The zone is not shared with this platform service."), nil)
	}
	pdnsZone, err := app.PowerDns.GetZone(ctx, zone, share.Subject)
	if err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Die Zone ließ sich nicht vom DNS-Server lesen.", "The zone could not be read from the DNS server."), fmt.Errorf("app.platformZoneGet: %w", err))
	}
	valuesYaml, err := toExternalDNSConfig(app, pdnsZone, externalDnsVersion)
	if err != nil {
		return errorResult(http.StatusInternalServerError, msg.T("Die external-dns-Konfiguration ließ sich nicht erzeugen.", "The external-dns configuration could not be generated."), fmt.Errorf("app.platformZoneGet: %w", err))
	}
	return http.StatusOK, gin.H{"zoneData": pdnsZone, "externalDnsValuesYaml": valuesYaml}, nil
}

// platformShareSubjects returns the key subjects of a zone's platform shares (for rotating their keys along with the owners').
func (app *AppData) platformShareSubjects(zone string) ([]string, error) {
	shares, err := app.Storage.ListPlatformShares(zone)
	if err != nil {
		return nil, err
	}
	subjects := make([]string, 0, len(shares))
	for _, s := range shares {
		subjects = append(subjects, s.Subject)
	}
	return subjects, nil
}
