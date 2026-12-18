package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/pfisterer/cloud-self-service-golib/token"
	"github.com/pfisterer/cloud-self-service-golib/tokengorm"
	"go.uber.org/zap"
)

const (
	kaasSubject  = "kaas@platform"
	personalZone = "alice-at-dhbw-de.users.dhbw.site"
)

var kaasService = PlatformService{ID: "kaas", Subject: kaasSubject, LabelDe: "Kubernetes-Dienst", LabelEn: "Kubernetes service"}

// platformSetup: a personal-zone rule WITHOUT sharing (platform sharing must not need it), Alice's zone, and the kaas service configured.
func platformSetup(t *testing.T, rule PolicyRule) *AppData {
	t.Helper()
	app := newTestApp(t)
	app.Config.PlatformServices = []PlatformService{kaasService}
	mustCreatePolicy(t, app, rule)
	addZone(t, app, "alice@dhbw.de", personalZone)
	return app
}

func personalRule() PolicyRule {
	return PolicyRule{ZonePattern: "%u.users.dhbw.site", ZoneSoa: "users.dhbw.site", TargetUserFilter: "*@dhbw.de"}
}

func TestParsePlatformServices(t *testing.T) {
	env := map[string]string{"PLATFORM_SERVICE_TOKEN_K8S_AAS": "dynz_token_abc"}
	services, err := parsePlatformServices(`[{"id":"kaas","label_de":"Kubernetes-Dienst","label_en":"Kubernetes service"},{"id":"k8s-aas","subject":"Other@Platform","label_de":"a","label_en":"b"}]`, func(k string) string { return env[k] }, "alertmanager@platform")
	if err != nil {
		t.Fatal(err)
	}
	if len(services) != 2 || services[0].Subject != "kaas@platform" || services[0].Token != "" || services[1].Subject != "other@platform" || services[1].Token != "dynz_token_abc" {
		t.Errorf("parsed: %+v", services)
	}
	if s, err := parsePlatformServices("", nil, ""); err != nil || s != nil {
		t.Errorf("empty: %v %v", s, err)
	}
	for name, raw := range map[string]string{
		"bad id":            `[{"id":"Kaas!","label_de":"a","label_en":"b"}]`,
		"duplicate id":      `[{"id":"kaas","label_de":"a","label_en":"b"},{"id":"kaas","label_de":"a","label_en":"b"}]`,
		"person subject":    `[{"id":"kaas","subject":"dennis@dhbw.de","label_de":"a","label_en":"b"}]`,
		"ingest subject":    `[{"id":"kaas","subject":"alertmanager@platform","label_de":"a","label_en":"b"}]`,
		"missing label":     `[{"id":"kaas","label_de":"a"}]`,
		"token in list":     `[{"id":"kaas","label_de":"a","label_en":"b","token":"dynz_token_x"}]`,
		"duplicate subject": `[{"id":"a1","subject":"x@platform","label_de":"a","label_en":"b"},{"id":"a2","subject":"x@platform","label_de":"a","label_en":"b"}]`,
		"no json":           `kaas`,
	} {
		if _, err := parsePlatformServices(raw, func(string) string { return "" }, "alertmanager@platform"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Any owner may share a personal zone (sharing with people off) with a configured service; others may not, an unknown service is 404, and the service is never an owner.
func TestPlatformShareAuthority(t *testing.T) {
	app := platformSetup(t, personalRule())
	ctx := context.Background()

	if status, _, _ := app.ZoneAddPlatformShare(ctx, claimsOf("bob@dhbw.de"), personalZone, "kaas"); status != http.StatusForbidden {
		t.Errorf("non-owner sharing: %d, want 403", status)
	}
	if status, _, _ := app.ZoneAddPlatformShare(ctx, claimsOf("alice@dhbw.de"), personalZone, "nope"); status != http.StatusNotFound {
		t.Errorf("unknown service: %d, want 404", status)
	}
	if status, _, _ := app.ZoneAddPlatformShare(ctx, claimsOf("alice@dhbw.de"), "missing.users.dhbw.site", "kaas"); status != http.StatusForbidden {
		t.Errorf("zone nobody owns: %d, want 403", status)
	}
	status, body, err := app.ZoneAddPlatformShare(ctx, claimsOf("alice@dhbw.de"), personalZone, "KAAS")
	if status != http.StatusOK {
		t.Fatalf("owner sharing: %d %v %v", status, body, err)
	}
	if ids := body.(gin.H)["platform_services"].([]string); len(ids) != 1 || ids[0] != "kaas" {
		t.Errorf("platform_services in the answer: %v", ids)
	}
	// Idempotent.
	if status, _, _ := app.ZoneAddPlatformShare(ctx, claimsOf("alice@dhbw.de"), personalZone, "kaas"); status != http.StatusOK {
		t.Errorf("sharing again: %d", status)
	}
	if owners, _ := app.Storage.ListZoneOwners(personalZone); len(owners) != 1 || owners[0] != "alice@dhbw.de" {
		t.Errorf("owners: %v — the service must not become one", owners)
	}

	// The owner's list shows the share; the service's own list shows the zone and nothing about owners.
	if z := listed(t, app, "alice@dhbw.de")[personalZone]; len(z.PlatformServices) != 1 || !z.PlatformSharingAllowed {
		t.Errorf("alice's list: %+v", z)
	}
	svcList, err := app.ZoneList(claimsOf(kaasSubject))
	if err != nil || len(svcList) != 1 || svcList[0].Name != personalZone || len(svcList[0].Owners) != 0 {
		t.Errorf("service list: %+v %v", svcList, err)
	}

	// Adding the service as an owner by address is refused.
	if status, _, _ := app.ZoneAddOwner(ctx, claimsOf("alice@dhbw.de"), personalZone, kaasSubject); status != http.StatusBadRequest {
		t.Errorf("adding the service as owner: %d, want 400", status)
	}

	// Switching it off: a non-owner cannot, the owner can, a second time is 404.
	if status, _, _ := app.ZoneRemovePlatformShare(ctx, claimsOf("bob@dhbw.de"), personalZone, "kaas"); status != http.StatusForbidden {
		t.Errorf("non-owner unsharing: %d, want 403", status)
	}
	if status, _, _ := app.ZoneRemovePlatformShare(ctx, claimsOf("alice@dhbw.de"), personalZone, "kaas"); status != http.StatusOK {
		t.Errorf("owner unsharing: %d", status)
	}
	if status, _, _ := app.ZoneRemovePlatformShare(ctx, claimsOf("alice@dhbw.de"), personalZone, "kaas"); status != http.StatusNotFound {
		t.Errorf("unsharing again: %d, want 404", status)
	}
	if svcList, _ := app.ZoneList(claimsOf(kaasSubject)); len(svcList) != 0 {
		t.Errorf("service still lists %v", svcList)
	}
}

// The service reading a zone: 404 when it does not exist, 403 when it is not shared with it (that is how it notices an owner switched the share off).
func TestPlatformServiceZoneGetWithoutShare(t *testing.T) {
	app := platformSetup(t, personalRule())
	ctx := context.Background()
	if status, _, _ := app.ZoneGet(ctx, claimsOf(kaasSubject), "missing.users.dhbw.site", "v0.15.0", false); status != http.StatusNotFound {
		t.Errorf("missing zone: %d, want 404", status)
	}
	if status, _, _ := app.ZoneGet(ctx, claimsOf(kaasSubject), personalZone, "v0.15.0", false); status != http.StatusForbidden {
		t.Errorf("zone not shared: %d, want 403", status)
	}
}

// The rule's kill switch refuses new shares.
func TestPlatformSharingKillSwitchRefuses(t *testing.T) {
	rule := personalRule()
	rule.PlatformSharingDisabled = true
	app := platformSetup(t, rule)
	if status, _, _ := app.ZoneAddPlatformShare(context.Background(), claimsOf("alice@dhbw.de"), personalZone, "kaas"); status != http.StatusForbidden {
		t.Errorf("sharing under a rule that forbids it: %d, want 403", status)
	}
	if z := listed(t, app, "alice@dhbw.de")[personalZone]; z.PlatformSharingAllowed {
		t.Errorf("list offers platform sharing: %+v", z)
	}
}

// Switching the kill switch on later removes the existing shares.
func TestPlatformSharingKillSwitchRemovesShares(t *testing.T) {
	app := platformSetup(t, personalRule())
	if status, _, _ := app.ZoneAddPlatformShare(context.Background(), claimsOf("alice@dhbw.de"), personalZone, "kaas"); status != http.StatusOK {
		t.Fatalf("sharing: %d", status)
	}
	rules, err := app.Storage.PolicyGetAll()
	if err != nil || len(rules) != 1 {
		t.Fatalf("rules: %v %v", rules, err)
	}
	r := rules[0]
	if _, err := app.PolicyUpdateRule(int64(r.ID), PolicyRuleRequest{ZonePattern: r.ZonePattern, ZoneSoa: r.ZoneSoa, TargetUserFilter: r.TargetUserFilter, PlatformSharingDisabled: true}); err != nil {
		t.Fatal(err)
	}
	if share, _ := app.Storage.GetPlatformShare(personalZone, "kaas"); share != nil {
		t.Error("the share survived switching platform sharing off")
	}
}

// A share of a service taken out of the configuration is removed by the startup prune.
func TestPrunePlatformSharesOfRemovedService(t *testing.T) {
	app := platformSetup(t, personalRule())
	if err := app.Storage.AddPlatformShare(personalZone, "old", "old@platform", "alice@dhbw.de"); err != nil {
		t.Fatal(err)
	}
	if err := app.Storage.AddPlatformShare(personalZone, "kaas", kaasSubject, "alice@dhbw.de"); err != nil {
		t.Fatal(err)
	}
	app.prunePlatformShares(context.Background())
	if share, _ := app.Storage.GetPlatformShare(personalZone, "old"); share != nil {
		t.Error("share of a removed service kept")
	}
	if share, _ := app.Storage.GetPlatformShare(personalZone, "kaas"); share == nil {
		t.Error("share of a configured service removed")
	}
}

// The middleware: a service reaches only its two read routes, an unconfigured @platform identity nothing, the ingest subject and people pass.
func TestPlatformServiceMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	app := &AppData{Log: zap.NewNop().Sugar()}
	app.Config.PlatformServices = []PlatformService{kaasService}
	app.Config.ZoneEvents.IngestSubject = "alertmanager@platform"

	router := func(identity string) http.Handler {
		r := gin.New()
		g := r.Group("/v1")
		g.Use(func(c *gin.Context) { c.Set(UserDataKey, &UserClaims{Email: identity}); c.Next() })
		g.Use(platformServiceMiddleware(app))
		ok := func(c *gin.Context) { c.Status(http.StatusOK) }
		g.GET("/zones/", ok)
		g.GET("/zones/:zone", ok)
		g.POST("/zones/:zone", ok)
		g.PUT("/zones/:zone/platform/:service", ok)
		g.GET("/policies/", ok)
		g.POST("/zone-events/ingest", ok)
		return r
	}
	cases := []struct {
		identity, method, path string
		want                   int
	}{
		{kaasSubject, "GET", "/v1/zones/", 200},
		{kaasSubject, "GET", "/v1/zones/a.example.com", 200},
		{kaasSubject, "POST", "/v1/zones/a.example.com", 403},
		{kaasSubject, "PUT", "/v1/zones/a.example.com/platform/kaas", 403},
		{kaasSubject, "GET", "/v1/policies/", 403},
		{"gone@platform", "GET", "/v1/zones/", 403},
		{"alertmanager@platform", "POST", "/v1/zone-events/ingest", 200},
		{"alice@dhbw.de", "POST", "/v1/zones/a.example.com", 200},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		router(tc.identity).ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s %s: %d, want %d", tc.identity, tc.method, tc.path, w.Code, tc.want)
		}
	}
}

// The configured token is provisioned for the service's subject, replaced when it changes and revoked when emptied.
func TestReconcilePlatformServiceTokens(t *testing.T) {
	app := newTestApp(t)
	ctx := context.Background()
	store := tokengorm.NewStore(app.Storage.db)
	secret := "dynz_token_" + strings.Repeat("a", 32)
	svc := kaasService
	svc.Token = secret
	if err := ReconcilePlatformServiceTokens(app.Storage, []PlatformService{svc}); err != nil {
		t.Fatal(err)
	}
	rec, err := store.ByHash(ctx, token.Hash(secret))
	if err != nil || rec.Subject != kaasSubject || rec.ReadOnly {
		t.Fatalf("provisioned: %+v %v", rec, err)
	}
	svc.Token = ""
	if err := ReconcilePlatformServiceTokens(app.Storage, []PlatformService{svc}); err != nil {
		t.Fatal(err)
	}
	if recs, _ := store.BySubject(ctx, kaasSubject); len(recs) != 0 {
		t.Errorf("token not revoked: %v", recs)
	}
	svc.Token = "short"
	if err := ReconcilePlatformServiceTokens(app.Storage, []PlatformService{svc}); err == nil {
		t.Error("a token without the prefix was accepted")
	}
}

// Against a real PowerDNS: the service gets its own key at once, the creator's rotation renews it, switching the share off deletes it, and deleting the zone removes the share.
func TestPlatformShareKeysAgainstPowerDns(t *testing.T) {
	const alice = "alice@dhbw.de"
	app := newPdnsTestApp(t)
	app.Config.PlatformServices = []PlatformService{kaasService}
	ctx := t.Context()
	zone := "alice-at-dhbw-de.example.com"
	mustCreatePolicy(t, app, PolicyRule{ZonePattern: "%u.example.com", ZoneSoa: "example.com", TargetUserFilter: "*@dhbw.de"})
	if _, err := app.ZoneCreateAuthorized(ctx, claimsOf(alice), zone); err != nil {
		t.Fatalf("alice could not create the zone: %v", err)
	}
	if status, resp, _ := app.ZoneAddPlatformShare(ctx, claimsOf(alice), zone, "kaas"); status != http.StatusOK {
		t.Fatalf("sharing: %d %v", status, resp)
	}
	svcKey := userKey(t, app, zone, kaasSubject)
	if svcKey == "" || svcKey == userKey(t, app, zone, alice) {
		t.Fatalf("service key %q (must exist and differ from alice's)", svcKey)
	}

	// The service reads the zone with exactly its own key and the external-dns values.
	status, body, err := app.ZoneGet(ctx, claimsOf(kaasSubject), zone, "v0.15.0", false)
	if status != http.StatusOK {
		t.Fatalf("service reading the zone: %d %v %v", status, body, err)
	}
	data := body.(gin.H)["zoneData"].(*ZoneDataResponse)
	if len(data.ZoneKeys) != 1 || data.ZoneKeys[0].Key != svcKey {
		t.Errorf("service got keys %+v", data.ZoneKeys)
	}
	if _, ok := body.(gin.H)["owners"]; ok {
		t.Error("the service got the owner list")
	}
	if yaml, _ := body.(gin.H)["externalDnsValuesYaml"].(string); !strings.Contains(yaml, svcKey) {
		t.Error("external-dns values without the service's key")
	}

	// The creator's rotation covers the service.
	if status, resp, _ := app.ZoneRotateKeys(ctx, claimsOf(alice), zone); status != http.StatusOK || resp.(gin.H)["rotated"] != 2 {
		t.Errorf("rotation: %d %v", status, resp)
	}
	rotated := userKey(t, app, zone, kaasSubject)
	if rotated == "" || rotated == svcKey {
		t.Error("the service's key was not rotated")
	}

	// Switching it off deletes the key; the service then gets 403.
	if status, resp, _ := app.ZoneRemovePlatformShare(ctx, claimsOf(alice), zone, "kaas"); status != http.StatusOK {
		t.Fatalf("unsharing: %d %v", status, resp)
	}
	if k := userKey(t, app, zone, kaasSubject); k != "" {
		t.Error("the service's key survived unsharing")
	}
	if status, _, _ := app.ZoneGet(ctx, claimsOf(kaasSubject), zone, "v0.15.0", false); status != http.StatusForbidden {
		t.Errorf("service after unsharing: %d, want 403", status)
	}

	// Deleting the zone removes the share with it.
	if status, _, _ := app.ZoneAddPlatformShare(ctx, claimsOf(alice), zone, "kaas"); status != http.StatusOK {
		t.Fatal("sharing again failed")
	}
	if err := app.ZoneDeleteAuthorized(ctx, claimsOf(alice), zone); err != nil {
		t.Fatalf("deleting the zone: %v", err)
	}
	if share, _ := app.Storage.GetPlatformShare(zone, "kaas"); share != nil {
		t.Error("the share outlived the zone")
	}
	if status, _, _ := app.ZoneGet(ctx, claimsOf(kaasSubject), zone, "v0.15.0", false); status != http.StatusNotFound {
		t.Errorf("service after deletion: %d, want 404", status)
	}
}
