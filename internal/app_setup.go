package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/gin-contrib/cors"
	"github.com/joho/godotenv"
	"github.com/pfisterer/cloud-self-service-golib/authn"
	"github.com/pfisterer/cloud-self-service-golib/ginweb"
	"github.com/pfisterer/cloud-self-service-golib/logging"
	"github.com/pfisterer/cloud-self-service-golib/redact"
	"go.uber.org/zap"

	ginzap "github.com/gin-contrib/zap"
	"github.com/gin-gonic/gin"
)

type AppData struct {
	Config   AppConfig
	Storage  *Storage
	PowerDns *PowerDnsClient
	Logger   *zap.Logger
	Log      *zap.SugaredLogger
	// Roles resolves a person's group tokens for user filters (ROLE_PROVIDER_URL); nil = no role provider, only e-mail entries and user:<email> match.
	Roles *RoleProvider

	// oidcVerifier is set once the web server is built; config.json asks it
	// whether the identity provider is answering, which is a state that changes
	// while the process runs.
	oidcVerifier *OIDCAuthVerifier
}

// SignInAvailable reports whether a new sign-in can currently work. True before
// anything has been verified: a provider nobody has asked anything of is not
// known to be broken.
func (app *AppData) SignInAvailable() bool {
	return app == nil || !app.oidcVerifier.KeysUnavailable()
}

func CreateAppLogger(appConfig AppConfig) (*zap.Logger, *zap.SugaredLogger) {
	logger, log := logging.Init(appConfig.DevMode)
	if appConfig.DevMode {
		log.Warn("app.SetupComponents: Running in development mode. This is not secure for production!")
	} else {
		log.Info("app.SetupComponents: Running in production mode.")
	}

	// Print application configuration
	logAppConfig(appConfig, log)

	return logger, log
}

func RunApplication() {
	// Load environment variables from .env file
	if err := godotenv.Load(); err != nil {
		fmt.Printf("app.SetupComponents: Failed to load the env vars: %v", err)
	}

	// Get application configuration from environment variables
	appConfig, err := GetAppConfigFromEnvironment()
	if err != nil {
		log.Fatal("Error loading application configuration: ", err)
	}

	// Load application configuration and create logger
	logger, log := CreateAppLogger(appConfig)
	defer logger.Sync()

	// Powerds client
	thisNsServer := fmt.Sprintf("%s.%s", appConfig.UpstreamDns.Name, appConfig.UpstreamDns.Zone)

	pdns, err := NewPowerDnsClient(
		appConfig.PowerDns.PdnsUrl, appConfig.PowerDns.PdnsVhost, appConfig.PowerDns.PdnsApiKey, appConfig.PowerDns.DefaultTTLSeconds,
		[]string{thisNsServer}, appConfig.ZoneDefaults.DefaultAdminTsigKeyName, appConfig.ZoneDefaults.DefaultAdminTsigKey,
		appConfig.ZoneDefaults.DefaultAdminTsigAlg,
		appConfig.ZoneDefaults.DefaultRecords,
		appConfig.ZoneDefaults.DefaultRecordsSoa,
		log,
	)
	if err != nil {
		log.Fatalf("Failed to create PowerDNS client: %v", err)
	}

	// Create storage component
	db, err := NewStorage(appConfig.Storage.DbType, appConfig.Storage.DbConnectionString, log)
	if err != nil {
		log.Fatalf("Failed to connect to the database: %v", err)
	}

	// Make the token store match the configured zone-events ingest credential
	// (provisions, rotates or revokes it — see ReconcileZoneEventsIngestToken).
	if err := ReconcileZoneEventsIngestToken(db, appConfig.ZoneEvents); err != nil {
		log.Fatalf("Failed to reconcile the zone-events ingest token: %v", err)
	}
	// The same for the tokens of the platform services.
	if err := ReconcilePlatformServiceTokens(db, appConfig.PlatformServices); err != nil {
		log.Fatalf("Failed to reconcile the tokens of the platform services: %v", err)
	}

	// Prepare application data
	appData := AppData{
		Config:   appConfig,
		Storage:  db,
		PowerDns: pdns,
		Logger:   logger,
		Log:      log,
		Roles:    NewRoleProvider(appConfig.RoleProvider.URL, appConfig.RoleProvider.Token, log),
	}
	if appData.Roles == nil {
		log.Info("app.RunApplication: no role provider configured (ROLE_PROVIDER_URL); group entries in user filters match nobody")
	}

	appData.warnAboutNonCanonicalZoneNames()

	// Shares with a service no longer configured, or under a rule that switched platform sharing off, lose their keys.
	go appData.prunePlatformSharesAfterRuleChange()

	// Start application
	go RunPeriodicUpstreamDnsUpdateCheck(appData)
	go RunPeriodicCaaCheck(&appData)
	if appData.Roles != nil {
		go RunPeriodicGroupShareSync(&appData)
	}

	// If requested, insert initial data into the database
	if appConfig.InitialDataScriptPath != "" {
		// Read the file contents
		scriptContent, err := os.ReadFile(appConfig.InitialDataScriptPath)
		if err != nil {
			log.Fatalf("Failed to read initial data script file: %v", err)
			return
		}

		// Create initial data provider
		initialDataProvider, err := NewJavaScriptEngine(&appData)
		err = initialDataProvider.Run(scriptContent)
		if err != nil {
			log.Fatalf("Failed to run initial data script: %v", err)
			return
		}

		log.Infof("Successfully executed initial data script: %s", appConfig.InitialDataScriptPath)
	}

	// Run the web server until SIGTERM, then drain it (ginweb.Serve): an http.Server with timeouts, and a rollout of the one replica answers what is in flight instead of refusing connections (25.11.2026).
	router := setupGinWebserver(&appData)
	err = ginweb.Serve(ginweb.NewServer(appConfig.WebServer.GinBindString, router))
	if err != nil {
		log.Fatalf("app.RunApp: Failed to start server: %v", err)
	}

	log.Info("app.RunApp: Application stopped.")
}

func setupGinWebserver(app *AppData) (router *gin.Engine) {
	// Determine the Gin mode based on the dev_mode variable
	gin_mode := gin.ReleaseMode
	if app.Config.DevMode {
		gin_mode = gin.TestMode // Or gin.TestMode or gin.DebugMode
	}

	app.Log.Debugf("Running Gin web server in '%s' mode.", gin_mode)

	// Set up the Gin router
	router = gin.New()

	// The language of every answer for people: German by default, English when the caller asks for it with Accept-Language (golib msg). First, so every middleware that refuses a request answers in it too.
	router.Use(ginweb.Language())

	if app.Config.DevMode {
		app.Log.Debugf("Completely disabling caching in development mode.")
		router.Use(ginweb.DisableCaching())
	}

	// Direct Gin's standard and error output streams to our custom Zap writer
	ginLogWriter := &logging.Writer{Logger: app.Log, Level: app.Log.Level()}
	gin.DefaultWriter = ginLogWriter
	gin.DefaultErrorWriter = ginLogWriter
	router.Use(ginzap.RecoveryWithZap(app.Logger, true))

	// Create OIDC Auth Verifier
	oidcConfig := OIDCVerifierConfig{
		IssuerURL: app.Config.WebServer.OIDCIssuerURL,
		ClientID:  app.Config.WebServer.OIDCClientID,
		JWKSURL:   app.Config.WebServer.OIDCJWKSURL,
	}

	oidcAuthVerifier, err := NewOIDCAuthVerifier(oidcConfig, app.Log)
	if err != nil {
		app.Log.Fatalf("Failed to initialize OIDCAuthVerifier: %v", err)
	}
	app.oidcVerifier = oidcAuthVerifier

	// The probes, without authentication: /healthz (the process serves) and /readyz (the database answers; the identity provider's keys are reported but do not take the pod out, since API tokens and dyndns work without it).
	app.probes().Mount(router)

	// Create static file server
	homeGroup := router.Group("/")
	homeGroup.Use(cors.Default())
	// These routes serve the landing page, swagger.json and config.json — all of
	// which embed the running version. Served uncached so a deploy is visible on
	// the next reload instead of whenever a browser cache expires. (The generated
	// TypeScript client used to be served here too and had the same problem
	// harder; it is an npm package consumed at build time now.) In DevMode the
	// whole router already gets this middleware.
	if !app.Config.DevMode {
		homeGroup.Use(ginweb.DisableCaching())
	}
	CreateHomeRoutes(homeGroup, app)

	// Create router group for  API routes for v1
	apiV1Group := router.Group("/v1")
	ginweb.EnableCORS(apiV1Group, ginweb.CORSOptions{
		AllowedOrigins: app.Config.WebServer.CORSAllowedOrigins,
		DevMode:        app.Config.DevMode,
		AllowHeaders:   []string{"Origin", "Content-Type", "Authorization", "X-DNS-Key-Name", "X-DNS-Key-Algorithm", "X-DNS-Key", authn.ActAsHeader},
		Log:            app.Log,
	})
	apiV1Group.Use(CombinedAuthMiddleware(oidcAuthVerifier, app.Storage, app.Log, app.Config.devUser(), app.Config.ZoneEvents.IngestSubject))
	apiV1Group.Use(platformServiceMiddleware(app))
	apiV1Group.Use(ActAsMiddleware(app.Config.DnsPolicyConfig.SuperAdminEmails, app.Log))
	// Owners through a group get (and lose) their rows before the request looks at them (zone_group_shares.go).
	apiV1Group.Use(groupAccessMiddleware(app))

	// The read-only rule for REST, mounted here rather than inside the auth
	// middleware: "anything but GET is a write" is true of these routes and of
	// nothing else, so it belongs to the group it describes.
	apiV1Group.Use(ginweb.RejectWritesForReadOnlyTokens(app.Log))
	CreateMeRoute(apiV1Group, app)
	CreateApiV1Zones(apiV1Group, app)
	CreateTokensApiGroup(apiV1Group, app)
	CreateRfc2136ClientApiGroup(apiV1Group, app)
	CreatePolicyApiGroup(apiV1Group, app)
	CreateZoneEventsApiGroup(apiV1Group, app)

	// The MCP endpoint: same authentication as /v1, deliberately WITHOUT
	// RejectWritesForReadOnlyTokens. Every MCP call is a POST, so the method
	// cannot say whether an operation writes — the tool does, and mcp.go checks
	// it there. No CORS: this is for an MCP client, not a browser.
	mcpGroup := router.Group("/mcp")
	// /mcp has no CORS group of its own, so the cross-origin guard EnableCORS brings to /v1 is mounted here.
	mcpGroup.Use(ginweb.RejectCrossOriginWrites(ginweb.CrossOriginOptions{DevMode: app.Config.DevMode, Log: app.Log}))
	mcpGroup.Use(CombinedAuthMiddleware(oidcAuthVerifier, app.Storage, app.Log, app.Config.devUser(), app.Config.ZoneEvents.IngestSubject))
	mcpGroup.Use(platformServiceMiddleware(app))
	mcpGroup.Use(ActAsMiddleware(app.Config.DnsPolicyConfig.SuperAdminEmails, app.Log))
	mcpGroup.Use(groupAccessMiddleware(app))
	RegisterMCPRoutes(mcpGroup, app)

	return router
}

func logAppConfig(appConfig AppConfig, log *zap.SugaredLogger) {
	var appConfigJson []byte
	var err error

	if appConfig.DevMode {
		appConfigJson, err = json.MarshalIndent(appConfig, "", "  ")
	} else {
		// Redact every secret before logging (SEC #10): these logs are shipped to Loki, so API keys, TSIG keys and DB passwords appear only as "set" or empty, nothing of their value.
		appConfig.UpstreamDns.Tsig_Secret = redact.Secret(appConfig.UpstreamDns.Tsig_Secret)
		appConfig.PowerDns.PdnsApiKey = redact.Secret(appConfig.PowerDns.PdnsApiKey)
		appConfig.ZoneDefaults.DefaultAdminTsigKey = redact.Secret(appConfig.ZoneDefaults.DefaultAdminTsigKey)
		appConfig.Storage.DbConnectionString = redact.ConnString(appConfig.Storage.DbConnectionString)
		appConfig.ZoneEvents.IngestToken = redact.Secret(appConfig.ZoneEvents.IngestToken)
		appConfig.RoleProvider.Token = redact.Secret(appConfig.RoleProvider.Token)
		// A copy: the slice shares its array with the configuration the app runs on.
		services := make([]PlatformService, len(appConfig.PlatformServices))
		for i, s := range appConfig.PlatformServices {
			s.Token = redact.Secret(s.Token)
			services[i] = s
		}
		appConfig.PlatformServices = services
		// In production mode, we use a compact JSON format without indentation
		appConfigJson, err = json.Marshal(appConfig)
	}

	//marshall the appConfig to JSON for logging
	if err != nil {
		log.Errorf("app.LogAppConfig: Failed to marshal appConfig to JSON: %v", err)
		return
	}

	log.Infof("app.LogAppConfig: Application configuration: %s", appConfigJson)
}

// probes are the readiness checks: the database must answer, the identity provider's keys are only reported.
func (app *AppData) probes() *ginweb.Health {
	h := &ginweb.Health{}
	if app.Storage != nil && app.Storage.db != nil {
		db := app.Storage.db
		h.AddCheck("database", func(ctx context.Context) error {
			sqlDB, err := db.DB()
			if err != nil {
				return err
			}
			return sqlDB.PingContext(ctx)
		})
	}
	if v := app.oidcVerifier; v != nil && v.Verifier != nil {
		h.AddDegraded("oidc_keys", func(context.Context) error {
			if v.KeysUnavailable() {
				return errors.New(v.Verifier.LastKeyFetchError())
			}
			return nil
		})
	}
	return h
}
