package app

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/pfisterer/cloud-self-service-golib/envconf"
)

type UpstreamDnsUpdateConfig struct {
	// The DNS server to which updates will be sent
	Server string `json:"server"`
	// TSIG key name for authenticating DNS updates
	Tsig_Name string `json:"tsig_name"`
	// TSIG algorithm for DNS updates
	Tsig_Alg string `json:"tsig_alg"`
	// TSIG secret for authenticating DNS updates
	Tsig_Secret string `json:"tsig_secret" validate:"omitempty,base64"`
	// Port of the DNS server
	Port uint16 `json:"port" validate:"port"`
	// DNS zone to be updated, also the zone this server is authoritative for (e.g., "example.com")
	Zone string `json:"zone" validate:"required"`
	// Name within the DNS zone, also the name of this server's NS record (e.g, "ns1").
	// Required: Name+Zone form the nameserver used as the SOA/NS of every created
	// zone. An empty Name would produce a malformed SOA (".zone") that PowerDNS
	// rejects, so we fail fast at startup instead.
	Name string `json:"name" validate:"required"`
	// Time to live for DNS records
	Ttl int `json:"ttl"`
	// Interval in seconds between DNS updates
	UpdateIntervalSeconds int `json:"interval"`
}

type PowerDnsConfig struct {
	// The URL of the PowerDNS API (e.g., http://localhost:8080)
	PdnsUrl string `json:"pdns_url" validate:"required,url"`
	// The vhost header to use when connecting to PowerDNS
	PdnsVhost string `json:"pdns_vhost" validate:"required"`
	// The API key for authenticating with PowerDNS. No default: a key everybody can read in this repository is no key, so PDNS_API_KEY must be set (startup fails otherwise).
	PdnsApiKey string `json:"pdns_api_key" validate:"required"`
	// DnsServerAddress is the PUBLICLY reachable address of this nameserver. It
	// is announced upstream as its A/AAAA record and shown to users in the dig /
	// cert-manager / external-dns examples, so it must be an address that works
	// from outside the cluster — hence the `ip` validation, a name never fits.
	// It is NOT where this service sends its own queries; see DnsQueryTarget.
	DnsServerAddress string `json:"dns_server_address" validate:"required,ip"`
	// DnsServerPort belongs to DnsServerAddress: the PUBLIC port, which is what
	// the dig / external-dns / cert-manager examples in the UI are built from.
	DnsServerPort uint16 `json:"dns_server_port" validate:"required,port"`
	// DnsQueryTarget is where this service sends its OWN AXFR and RFC 2136
	// traffic — a host:port that only has to resolve from here. In the cluster
	// that is the PowerDNS Service ("pdns-dns:53"), which keeps the traffic
	// internal; it used to reuse DnsServerAddress, so every zone transfer left
	// via the public address and came back in through dnsdist.
	DnsQueryTarget string `json:"dns_query_target" validate:"required,hostname_port"`
	// The default TTL for DNS records served by PowerDNS when they are created by this application
	DefaultTTLSeconds uint32 `json:"default_ttl_seconds"`
	// AdvertisedNameserver is the public NS hostname (e.g. ns.cloud-ns.dhbw-mannheim.de.)
	// shown to users in the dig / cert-manager / external-dns examples. Purely
	// cosmetic: the API itself always talks to DnsServerAddress (a literal IP).
	// Empty -> the examples fall back to DnsServerAddress.
	AdvertisedNameserver string `json:"advertised_nameserver"`
}

// AdvertisedServer returns the nameserver to show to users (the public NS
// hostname if configured, otherwise the literal DnsServerAddress).
func (p PowerDnsConfig) AdvertisedServer() string {
	if p.AdvertisedNameserver != "" {
		return p.AdvertisedNameserver
	}
	return p.DnsServerAddress
}

type StorageConfig struct {
	// The type of database to use
	DbType string `json:"db_type" validate:"oneof=sqlite postgres mysql"`
	// The connection string for the database (using GORM format)
	DbConnectionString string `json:"db_connection_string" validate:"required"`
}

type WebServerConfig struct {
	// The OIDC issuer URL for authentication
	OIDCIssuerURL string `json:"oidc_issuer_url" validate:"required,url"`
	// The OIDC client ID for authentication
	OIDCClientID string `json:"oidc_client_id" validate:"required"`
	// OIDCJWKSURL is the provider's key set, e.g.
	// https://sso.example/realms/x/protocol/openid-connect/certs.
	//
	// Set it and this service starts without asking the provider anything: the
	// keys are fetched when the first token needs checking and cached after
	// that. Empty means the address is discovered from the issuer at startup,
	// which requires the provider to be up in that second — on 2026-09-25 a
	// Keycloak outage during a power cut therefore kept every restarting pod
	// down long after our own cluster was healthy.
	OIDCJWKSURL string `json:"oidc_jwks_url"`
	// The bind string for the Gin web server (e.g., ":8082")
	GinBindString string `json:"gin_bind_string" validate:"required"`
	// The base URL for the web server (e.g., "http://localhost:8082")
	WebserverBaseUrl string `json:"webserver_base_url" validate:"required,url"`
	// The TTL (in hours) for API tokens, used when the request names none.
	ApiTokenTTLHours int `json:"api_token_ttl_hours"`
	// ApiTokenMaxTTLHours is the longest lifetime a caller may ask for (API_TOKEN_MAX_TTL_HOURS, default one year). Without it any number of hours was accepted, so "never expires" being off only meant "expires in a thousand years". A token without expiry is ApiTokenAllowNeverExpires' decision, not this one's.
	ApiTokenMaxTTLHours int `json:"api_token_max_ttl_hours" validate:"min=1"`
	// ApiTokenAllowNeverExpires decides whether a token may be issued with no
	// expiry at all. Off by default: a permanent credential is an operator's
	// decision, not a user's. On for this deployment because the typical DNS
	// token lives in a home router, where an expiry nobody is reminded of is a
	// silent failure months later.
	ApiTokenAllowNeverExpires bool `json:"api_token_allow_never_expires"`
	// The version of the external DNS image to use
	ExternalDnsVersion string `json:"external_dns_version" validate:"required"`
	// CORSAllowedOrigins lists the exact browser origins allowed to call this
	// API cross-origin, e.g. "https://selfservice.dhbw.cloud". Empty (the
	// default) allows none: behind the BFF the SPA is same-origin with the API.
	// dyndns clients are not browsers and never see a CORS check.
	CORSAllowedOrigins []string `json:"cors_allowed_origins"`
}

type DefaultRecord struct {
	// The name of the record (relative to the zone, e.g., "_acme-challenge")
	Name string `json:"name"`
	// The type of record (e.g., "CNAME", "TXT", "A")
	Type string `json:"type"`
	// The content of the record (e.g., "auth.my-proxy.int")
	Content string `json:"content"`
	// Optional TTL, defaults to zone default if 0
	TTL uint32 `json:"ttl,omitempty"`
}

type ZoneDefaults struct {
	// List of default records to create in each new user (leaf) zone (e.g., ""[{"name":"_acme-challenge","type":"CNAME","content":"auth.my-proxy.int","ttl":300}]"")
	DefaultRecords []DefaultRecord `json:"default_records" validate:"omitempty"`
	// List of default records to create ONLY in the SOA/base (intermediate) zones,
	// not in user (leaf) zones — e.g. the enforced CAA. Kept out of leaf zones so a
	// user's zone TSIG key cannot delete or override it; it still applies to all
	// child names below via CAA tree-climbing.
	DefaultRecordsSoa []DefaultRecord `json:"default_records_soa" validate:"omitempty"`
	// TSIG key name for admin updates, added to all zones (intermediate and requested)provider
	DefaultAdminTsigKeyName string `json:"default_admin_tsig_name,omitempty" validate:"omitempty"`
	// TSIG key for for admin updates, added to all zones (intermediate and requested)provider
	DefaultAdminTsigKey string `json:"default_admin_tsig_key,omitempty" validate:"omitempty"`
	// TSIG algorithm for for admin updates, added to all zones (intermediate and requested)provider
	DefaultAdminTsigAlg string `json:"default_admin_tsig_alg,omitempty" validate:"omitempty"`
}

type DnsPolicyConfig struct {
	SuperAdminEmails map[string]struct{} `json:"super_admin_emails"`
	// MaxZonesPerUser is how many zones one person may create (DNS_MAX_ZONES_PER_USER, default 50; 0 = no limit). Counted are the zones the person created and those they hold through a group share, subzones included; zones shared with them by address or joined are not. Super admins are exempt.
	MaxZonesPerUser int `json:"max_zones_per_user" validate:"min=0"`
	// Filename of a JavaScript script to initialize default policies and data
}

// RoleProviderConfig is where a person's group tokens come from (role-provider-service). Empty URL = no role provider.
type RoleProviderConfig struct {
	// URL of role-provider-service, e.g. http://role-provider-service:8085 (ROLE_PROVIDER_URL).
	URL string `json:"url"`
	// Token is a read token of the role provider (one of its API_TOKENS; ROLE_PROVIDER_API_TOKEN).
	Token string `json:"token"`
}

// CaaCheckConfig configures the periodic search for CAA records in user zones. The enforced CAA lives in the base zones, where users cannot write; but a CAA lookup takes the closest CAA record set, so a CAA record in a user's own zone would override it for every name below. The check reports each such record set as a zone event and can remove it.
type CaaCheckConfig struct {
	// IntervalMinutes between two runs (CAA_CHECK_INTERVAL_MINUTES, default 60); 0 switches the check off.
	IntervalMinutes int `json:"interval_minutes" validate:"min=0"`
	// DeleteRecords removes every CAA record set found in a user zone (CAA_CHECK_DELETE_RECORDS, default false); the finding is still reported as a zone event.
	DeleteRecords bool `json:"delete_records"`
}

type AppConfig struct {
	RoleProvider    RoleProviderConfig      `json:"role_provider"`
	UpstreamDns     UpstreamDnsUpdateConfig `json:"upstream_dns_config"`
	PowerDns        PowerDnsConfig          `json:"powerdns_config"`
	Storage         StorageConfig           `json:"storage_config"`
	WebServer       WebServerConfig         `json:"webserver_config"`
	ZoneDefaults    ZoneDefaults            `json:"zone_defaults"`
	DnsPolicyConfig DnsPolicyConfig         `json:"dns_policy_config"`
	ZoneEvents      ZoneEventsConfig        `json:"zone_events_config"`
	CaaCheck        CaaCheckConfig          `json:"caa_check_config"`
	// PlatformServices are the services owners can share a zone with (PLATFORM_SERVICES, tokens from PLATFORM_SERVICE_TOKEN_<ID>); see PlatformService.
	PlatformServices []PlatformService `json:"platform_services"`
	// Path to the initial data script file (JavaScript) to run on startup
	InitialDataScriptPath string `json:"initial_data_script_path,omitempty"`
	// Flag indicating if the application is running in development mode
	DevMode bool `json:"dev_mode"`
	// DevAuthUser is who a request without a bearer is in development mode (DEV_AUTH_USER); other people are reached with X-Act-As.
	DevAuthUser string `json:"dev_auth_user,omitempty"`
}

// devUser is the development sign-in, "" outside development mode.
func (c AppConfig) devUser() string {
	if !c.DevMode {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(c.DevAuthUser))
}

func GetAppConfigFromEnvironment() (AppConfig, error) {
	err := error(nil)

	appConfig := AppConfig{
		UpstreamDns: UpstreamDnsUpdateConfig{
			Server:                envconf.String("UPSTREAM_DNS_SERVER", ""),
			Port:                  uint16(envconf.Int("UPSTREAM_DNS_PORT", 53)),
			Zone:                  envconf.String("UPSTREAM_DNS_ZONE", ""),
			Name:                  envconf.String("UPSTREAM_DNS_NAME", ""),
			Tsig_Name:             envconf.String("UPSTREAM_DNS_TSIG_NAME", ""),
			Tsig_Alg:              envconf.String("UPSTREAM_DNS_TSIG_ALG", ""),
			Tsig_Secret:           envconf.String("UPSTREAM_DNS_TSIG_SECRET", ""),
			Ttl:                   envconf.Int("UPSTREAM_DNS_TTL", 900),
			UpdateIntervalSeconds: envconf.Int("UPSTREAM_DNS_UPDATE_INTERVAL", 60*60),
		},
		PowerDns: PowerDnsConfig{
			PdnsUrl:    envconf.String("PDNS_URL", "http://localhost:8080"),
			PdnsVhost:  envconf.String("PDNS_VHOST", "localhost"),
			PdnsApiKey: envconf.String("PDNS_API_KEY", ""),
			// Loopback, not "localhost": this is validated as (and used as) a
			// literal IP — it is the address published upstream as this
			// nameserver's A/AAAA record, so a hostname never fits. ::1 works
			// just as well when the local PowerDNS is reachable over IPv6.
			DnsServerAddress:     envconf.String("PDNS_SERVER_ADDRESS", "127.0.0.1"),
			DnsServerPort:        uint16(envconf.Int("PDNS_SERVER_PORT", 15353)),
			DnsQueryTarget:       envconf.String("PDNS_QUERY_TARGET", "127.0.0.1:15353"),
			DefaultTTLSeconds:    uint32(envconf.Int("PDNS_SERVER_DEFAULT_TTL", int((365 * 24 * time.Hour).Seconds()))),
			AdvertisedNameserver: envconf.String("PDNS_ADVERTISED_NAMESERVER", ""),
		},
		Storage: StorageConfig{
			DbType:             envconf.String("DB_TYPE", "sqlite"),
			DbConnectionString: envconf.String("DB_CONNECTION_STRING", "file::memory:?cache=shared"),
		},
		WebServer: WebServerConfig{
			ApiTokenTTLHours:          envconf.Int("API_TOKEN_TTL_HOURS", 24),
			ApiTokenMaxTTLHours:       envconf.Int("API_TOKEN_MAX_TTL_HOURS", 365*24),
			ApiTokenAllowNeverExpires: envconf.Bool("API_TOKEN_ALLOW_NEVER_EXPIRES", false),
			OIDCIssuerURL:             envconf.String("OIDC_ISSUER_URL", ""),
			OIDCClientID:              envconf.String("OIDC_CLIENT_ID", ""),
			OIDCJWKSURL:               envconf.String("OIDC_JWKS_URL", ""),
			GinBindString:             envconf.String("API_BIND", ":8082"),
			WebserverBaseUrl:          envconf.String("API_BASE_URL", "http://localhost:8082"),
			ExternalDnsVersion:        envconf.String("EXTERNAL_DNS_IMAGE_VERSION", "v0.19.0"),
			CORSAllowedOrigins:        envconf.StringSlice("CORS_ALLOWED_ORIGINS", []string{}),
		},
		ZoneDefaults: ZoneDefaults{
			DefaultAdminTsigKeyName: envconf.String("ZONE_DEFAULTS_ADMIN_TSIG_NAME", ""),
			DefaultAdminTsigKey:     envconf.String("ZONE_DEFAULTS_ADMIN_TSIG_KEY", ""),
			DefaultAdminTsigAlg:     envconf.String("ZONE_DEFAULTS_ADMIN_TSIG_ALG", ""),
			DefaultRecords: func() []DefaultRecord {
				raw := envconf.String("ZONE_DEFAULTS_ADMIN_RECORDS", "[]")
				var records []DefaultRecord
				if err = json.Unmarshal([]byte(raw), &records); err != nil {
					err = fmt.Errorf("failed to parse ZONE_DEFAULTS_ADMIN_RECORDS: %w", err)
				}
				return records
			}(),
			DefaultRecordsSoa: func() []DefaultRecord {
				raw := envconf.String("ZONE_DEFAULTS_SOA_RECORDS", "[]")
				var records []DefaultRecord
				if err = json.Unmarshal([]byte(raw), &records); err != nil {
					err = fmt.Errorf("failed to parse ZONE_DEFAULTS_SOA_RECORDS: %w", err)
				}
				return records
			}(),
		},
		DnsPolicyConfig: DnsPolicyConfig{
			SuperAdminEmails: envconf.StringSet("DNS_POLICY_SUPERADMIN_EMAILS", map[string]struct{}{}, strings.ToLower),
			MaxZonesPerUser:  envconf.Int("DNS_MAX_ZONES_PER_USER", 50),
		},
		CaaCheck: CaaCheckConfig{
			IntervalMinutes: envconf.Int("CAA_CHECK_INTERVAL_MINUTES", 60),
			DeleteRecords:   envconf.Bool("CAA_CHECK_DELETE_RECORDS", false),
		},
		ZoneEvents: ZoneEventsConfig{
			IngestSubject: envconf.String("ZONE_EVENTS_INGEST_SUBJECT", "alertmanager@platform"),
			IngestToken:   envconf.String("ZONE_EVENTS_INGEST_TOKEN", ""),
			// Class names are alert names, so the case is preserved (unlike the
			// super-admin e-mails above).
			AllowedClasses: envconf.StringSet("ZONE_EVENTS_ALLOWED_CLASSES", map[string]struct{}{"DnsClientMisconfig": {}}),
			// Must comfortably exceed the Alertmanager's repeat_interval (12h in
			// this deployment), or events flap out of the UI between refreshes.
			TTLHours: envconf.Int("ZONE_EVENTS_TTL_HOURS", 24),
		},

		RoleProvider: RoleProviderConfig{
			URL:   envconf.String("ROLE_PROVIDER_URL", ""),
			Token: envconf.String("ROLE_PROVIDER_API_TOKEN", ""),
		},

		InitialDataScriptPath: envconf.String("INITIAL_DATA_SCRIPT_PATH", ""),
		DevMode:               envconf.String("API_MODE", "production") == "development",
		DevAuthUser:           envconf.String("DEV_AUTH_USER", "root.admin@uni.example"),
	}

	//Validate the configuration
	if err != nil {
		return AppConfig{}, err
	}

	appConfig.PlatformServices, err = parsePlatformServices(envconf.String("PLATFORM_SERVICES", ""), os.Getenv, appConfig.ZoneEvents.IngestSubject)
	if err != nil {
		return AppConfig{}, err
	}
	if strings.TrimSpace(appConfig.RoleProvider.URL) != "" && strings.TrimSpace(appConfig.RoleProvider.Token) == "" {
		return AppConfig{}, fmt.Errorf("ROLE_PROVIDER_URL is set but ROLE_PROVIDER_API_TOKEN is empty: the role provider answers nothing without a read token")
	}

	err = appConfig.Validate()

	return appConfig, err

}

func (config *AppConfig) Validate() error {
	validate := validator.New(validator.WithRequiredStructEnabled())

	if err := validate.Struct(config); err != nil {

		// This part converts the generic error into a list of specific errors
		if validationErrors, ok := err.(validator.ValidationErrors); ok {

			// Format the errors for better readability
			return fmt.Errorf("configuration validation failed: %s", formatValidationErrors(validationErrors))
		}
		return err // Return other types of errors if any
	}
	return nil
}

// Helper to format validation errors
func formatValidationErrors(errs validator.ValidationErrors) string {
	var errorMessages strings.Builder
	for _, e := range errs {
		errorMessages.WriteString(fmt.Sprintf(
			"\n - Field '%s' failed on the '%s' tag (Value: '%v')",
			e.Field(),
			e.Tag(),
			e.Value(),
		))
	}
	return errorMessages.String()
}
