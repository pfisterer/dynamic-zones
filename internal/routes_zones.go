package app

import (
	"net/http"
	"regexp"

	"github.com/gin-gonic/gin"
	"github.com/pfisterer/cloud-self-service-golib/ginweb"
	"github.com/pfisterer/cloud-self-service-golib/msg"
)

// dockerTagPattern is what a Docker image tag may look like. The image-version query parameter is written verbatim into the external-dns values YAML, so anything else (a newline, a colon and a space) would let the caller add keys of their own to a file people paste into their cluster.
var dockerTagPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

func CreateApiV1Zones(v1 *gin.RouterGroup, app *AppData) *gin.RouterGroup {
	v1.GET("/zones/", getZones(app))
	v1.GET("/zones/:zone", getZone(app))
	v1.POST("/zones/:zone", postZone(app))
	v1.DELETE("/zones/:zone", deleteZone(app))

	// Explicit join: a policy-entitled user becomes a co-owner of a shareable zone.
	v1.POST("/zones/:zone/join", joinZone(app))

	// Zone sharing: manage co-owners and rotate keys (owner-only).
	v1.GET("/zones/:zone/owners", listZoneOwners(app))
	v1.POST("/zones/:zone/owners", addZoneOwner(app))
	v1.DELETE("/zones/:zone/owners/:owner", removeZoneOwner(app))
	v1.POST("/zones/:zone/keys/rotate", rotateZoneKeys(app))

	// Sharing with a group of the role provider: its members own the zone for as long as they are in the group.
	v1.POST("/zones/:zone/groups", addZoneGroupShare(app))
	v1.DELETE("/zones/:zone/groups/:group", removeZoneGroupShare(app))

	// Sharing with a platform service (e.g. the Kubernetes service): it gets its own key of the zone until an owner switches the share off.
	v1.PUT("/zones/:zone/platform/:service", addZonePlatformShare(app))
	v1.DELETE("/zones/:zone/platform/:service", removeZonePlatformShare(app))
	v1.GET("/platform/services", listPlatformServices(app))

	return v1
}

// AddOwnerRequest is the request body for adding a zone owner.
type AddOwnerRequest struct {
	Email string `json:"email" binding:"required"`
}

// AddGroupShareRequest is the request body for sharing a zone with a group.
type AddGroupShareRequest struct {
	// Group is the role provider's token of the group, group:<id> or group:<id>#<relation>.
	Group string `json:"group" binding:"required"`
}

// addZoneGroupShare shares a zone with a group.
//
//	@Summary		Share a zone with a group
//	@Description	Shares the zone with a group of the role provider (group:<id> or group:<id>#<relation>): every member owns the zone and the zones delegated below it (own row and own TSIG key) for as long as they are in the group, may share it further and may delete it. Members get their access with their next request (or within 15 minutes) and lose it the same way when they leave the group. The zone counts toward each member's limit of zones. Needs an owner of the zone (or a super admin) and a rule that allows sharing.
//	@Tags			zones
//	@Produce		json
//	@Security		Bearer
//	@Param			zone	path		string					true	"The zone name."
//	@Param			body	body		AddGroupShareRequest	true	"The group."
//	@Success		200		{object}	map[string]any			"The updated owners and groups."
//	@ID				addZoneGroupShare
//	@Router			/v1/zones/{zone}/groups [post]
func addZoneGroupShare(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		var req AddGroupShareRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			abortErr(c, http.StatusBadRequest, msg.T("Ungültige Anfrage.", "Invalid request."))
			return
		}
		status, resp, _ := app.ZoneAddGroupShare(c.Request.Context(), user, zone, req.Group)
		writeResult(c, status, resp)
	}
}

// PlatformServicesResponse lists the platform services a zone can be shared with.
type PlatformServicesResponse struct {
	Services []PlatformServiceInfo `json:"services"`
}

// listPlatformServices lists the platform services.
//
//	@Summary		List the platform services
//	@Description	Lists the services of the platform a zone can be shared with (id and labels), e.g. the Kubernetes service that writes the DNS records of a cluster. Empty when none is configured.
//	@Tags			zones
//	@Produce		json
//	@Security		Bearer
//	@Success		200	{object}	PlatformServicesResponse	"The platform services."
//	@ID				listPlatformServices
//	@Router			/v1/platform/services [get]
func listPlatformServices(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.JSON(http.StatusOK, PlatformServicesResponse{Services: app.PlatformServicesList()})
	}
}

// addZonePlatformShare shares a zone with a platform service.
//
//	@Summary		Share a zone with a platform service
//	@Description	Shares the zone with a platform service (GET /v1/platform/services lists them): the service gets its own TSIG key of the zone right away and reads it with GET /v1/zones/{zone} using its own token, e.g. to write the DNS records of a Kubernetes cluster. The service does not become an owner and gets no access to the zones below. Works for personal zones too (it does not need sharing_allowed), unless the zone's rule switched it off (platform_sharing_disabled). Any owner of the zone (or a super admin) may. Idempotent.
//	@Tags			zones
//	@Produce		json
//	@Security		Bearer
//	@Param			zone	path		string			true	"The zone name."
//	@Param			service	path		string			true	"The id of the platform service."
//	@Success		200		{object}	map[string]any	"The updated owners and shares."
//	@Failure		403		{object}	map[string]any	"Not an owner, or the zone's rule does not allow it."
//	@Failure		404		{object}	map[string]any	"No such zone or service."
//	@ID				addZonePlatformShare
//	@Router			/v1/zones/{zone}/platform/{service} [put]
func addZonePlatformShare(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		status, resp, err := app.ZoneAddPlatformShare(c.Request.Context(), user, zone, c.Param("service"))
		if err != nil {
			app.Log.Warnf("addZonePlatformShare: %v", err)
		}
		writeResult(c, status, resp)
	}
}

// removeZonePlatformShare stops sharing a zone with a platform service.
//
//	@Summary		Stop sharing a zone with a platform service
//	@Description	Removes the share: the service's key of the zone is deleted and stops working at once; the service then gets 403 for the zone. Any owner of the zone (or a super admin) may.
//	@Tags			zones
//	@Produce		json
//	@Security		Bearer
//	@Param			zone	path		string			true	"The zone name."
//	@Param			service	path		string			true	"The id of the platform service."
//	@Success		200		{object}	map[string]any	"The updated owners and shares."
//	@Failure		403		{object}	map[string]any	"Not an owner."
//	@Failure		404		{object}	map[string]any	"The zone is not shared with this service."
//	@ID				removeZonePlatformShare
//	@Router			/v1/zones/{zone}/platform/{service} [delete]
func removeZonePlatformShare(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		status, resp, err := app.ZoneRemovePlatformShare(c.Request.Context(), user, zone, c.Param("service"))
		if err != nil {
			app.Log.Warnf("removeZonePlatformShare: %v", err)
		}
		writeResult(c, status, resp)
	}
}

// removeZoneGroupShare ends the share of a zone with a group.
//
//	@Summary		Stop sharing a zone with a group
//	@Description	Removes the share; the group's members lose the zone (and the zones below it) unless they own it in their own right or through another group. Any owner of the zone (or a super admin) may do it.
//	@Tags			zones
//	@Produce		json
//	@Security		Bearer
//	@Param			zone	path		string			true	"The zone name."
//	@Param			group	path		string			true	"The group token, URL-encoded (group:<id> or group:<id>%23<relation>)."
//	@Success		200		{object}	map[string]any	"The updated owners and groups."
//	@ID				removeZoneGroupShare
//	@Router			/v1/zones/{zone}/groups/{group} [delete]
func removeZoneGroupShare(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		status, resp, _ := app.ZoneRemoveGroupShare(c.Request.Context(), user, zone, c.Param("group"))
		writeResult(c, status, resp)
	}
}

// joinZone lets a policy-entitled user become a co-owner of a shareable zone.
//
//	@Summary		Join a shared zone
//	@Description	Makes the caller a co-owner (own row + own TSIG key) of an existing zone they are policy-entitled to and whose rule allows sharing.
//	@Tags			zones
//	@Produce		json
//	@Security		Bearer
//	@Param			zone	path		string			true	"The zone name."
//	@Success		200		{object}	map[string]any	"The updated owner list."
//	@ID				joinZone
//	@Router			/v1/zones/{zone}/join [post]
func joinZone(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		status, resp, _ := app.ZoneJoin(c.Request.Context(), user, zone)
		writeResult(c, status, resp)
	}
}

// listZoneOwners lists the owners of a zone.
//
//	@Summary		List zone owners
//	@Description	Lists the users that currently manage (own) a zone.
//	@Tags			zones
//	@Produce		json
//	@Security		Bearer
//	@Param			zone	path		string			true	"The zone name."
//	@Success		200		{object}	map[string]any	"The zone owners."
//	@ID				listZoneOwners
//	@Router			/v1/zones/{zone}/owners [get]
func listZoneOwners(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		isOwner, err := app.Storage.IsZoneOwner(user.Identity(), zone)
		if err != nil {
			abortErr(c, http.StatusInternalServerError, msg.T("Die Eigentümer der Zone ließen sich nicht prüfen.", "The owners of the zone could not be checked."))
			return
		}
		if !isOwner {
			abortErr(c, http.StatusForbidden, msg.T("Kein Eigentümer dieser Zone.", "Not an owner of this zone."))
			return
		}
		status, resp, _ := app.ownersResult(zone)
		writeResult(c, status, resp)
	}
}

// addZoneOwner adds a co-owner to a zone.
//
//	@Summary		Add a zone owner
//	@Description	Adds a user as a co-owner (own row + own TSIG key). Owner-only; the zone must be shareable.
//	@Tags			zones
//	@Accept			json
//	@Produce		json
//	@Security		Bearer
//	@Param			zone	path		string			true	"The zone name."
//	@Param			body	body		AddOwnerRequest	true	"The owner to add."
//	@Success		200		{object}	map[string]any	"The updated owner list."
//	@ID				addZoneOwner
//	@Router			/v1/zones/{zone}/owners [post]
func addZoneOwner(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		var req AddOwnerRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			abortErr(c, http.StatusBadRequest, msg.T("Ungültige Anfrage.", "Invalid request."))
			return
		}
		status, resp, _ := app.ZoneAddOwner(c.Request.Context(), user, zone, req.Email)
		writeResult(c, status, resp)
	}
}

// removeZoneOwner removes a co-owner from a zone.
//
//	@Summary		Remove a zone owner
//	@Description	Removes an owner (row + their TSIG key). Removing someone else is for the zone's creator (or a super admin); any other owner may only remove themself, i.e. leave. An owner through a group share cannot be removed this way (409; remove the group share). The creator cannot leave, and the last owner cannot be removed.
//	@Tags			zones
//	@Produce		json
//	@Security		Bearer
//	@Param			zone	path		string			true	"The zone name."
//	@Param			owner	path		string			true	"The owner email to remove."
//	@Success		200		{object}	map[string]any	"The updated owner list."
//	@ID				removeZoneOwner
//	@Router			/v1/zones/{zone}/owners/{owner} [delete]
func removeZoneOwner(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		owner := c.Param("owner")
		status, resp, _ := app.ZoneRemoveOwner(c.Request.Context(), user, zone, owner)
		writeResult(c, status, resp)
	}
}

// rotateZoneKeys regenerates every owner's TSIG key for a zone.
//
//	@Summary		Rotate zone keys
//	@Description	Regenerates TSIG keys (e.g. after a suspected key compromise). The zone's creator (or a super admin) rotates every owner's key and all owners must re-fetch theirs; any other owner rotates only their own.
//	@Tags			zones
//	@Produce		json
//	@Security		Bearer
//	@Param			zone	path		string			true	"The zone name."
//	@Success		200		{object}	map[string]any	"Rotation result."
//	@ID				rotateZoneKeys
//	@Router			/v1/zones/{zone}/keys/rotate [post]
func rotateZoneKeys(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		status, resp, _ := app.ZoneRotateKeys(c.Request.Context(), user, zone)
		writeResult(c, status, resp)
	}
}

// AvailableZonesResponse defines the structure of the response for the /v1/zones/ endpoint.
type AvailableZonesResponse struct {
	Zones []ZoneStatus `json:"zones"`
}

type ZoneStatus struct {
	Name                      string `json:"name"`
	Exists                    bool   `json:"exists"`
	AlreadyTakenBySomeoneElse bool   `json:"already_taken_by_someone_else,omitempty"`
	// CanJoin: the zone exists, the user is policy-entitled and sharing is on, but
	// they are not yet an owner -> they may explicitly join it.
	CanJoin bool `json:"can_join,omitempty"`
	// AllowSubdomains: the user may create delegated subzones under this zone.
	AllowSubdomains bool `json:"allow_subdomains"`
	// Parent: for a created subzone, the base zone it is delegated under
	// (empty for policy base zones). Lets the UI indent subzones under their parent.
	Parent string `json:"parent,omitempty"`
	// ZoneSoa: for a top-level zone, the zone it was given out of — the governing policy rule's zone_soa (e.g. users.dhbw.site for a personal zone), or for a zone shared with the user the SOA of the rule that governs it. The part of the name the user does not own, which the UI groups the zones by. Empty for subzones (they belong to their parent) and when no rule governs the zone any more.
	ZoneSoa string `json:"zone_soa,omitempty"`
	// Owners: the users currently managing this (existing) zone. Shown in the UI
	// so a shared zone's co-owners are visible before opening it.
	Owners []string `json:"owners,omitempty"`
	// Creator: which of the owners created the zone — the only one (besides a super admin) who may delete it, remove other owners or rotate their keys. Like Owners, only shown to an owner.
	Creator string `json:"creator,omitempty"`
	// Groups: the groups (group:<id> or group:<id>#<relation>) the zone is shared with. Only shown to an owner.
	Groups []string `json:"groups,omitempty"`
	// Via: the group through which the caller holds the zone; empty when it is theirs in their own right.
	Via string `json:"via,omitempty"`
	// OwnersVia: which owners hold the zone through which group (the rest own it in their own right). Only shown to an owner.
	OwnersVia map[string]string `json:"owners_via,omitempty"`
	// SharingAllowed: whether this zone may be shared (governing rule opt-in).
	SharingAllowed bool `json:"sharing_allowed"`
	// PlatformSharingAllowed: whether the zone may be shared with a platform service (the governing rule has not switched it off). Only shown to an owner.
	PlatformSharingAllowed bool `json:"platform_sharing_allowed,omitempty"`
	// PlatformServices: the ids of the platform services the zone is shared with (GET /v1/platform/services names them). Only shown to an owner.
	PlatformServices []string `json:"platform_services,omitempty"`
	// Deprecated: the zone comes from a deprecated rule — it keeps working, but the rule offers no new zones (a newer rule usually grants a shorter name). Only listed when the user owns the zone.
	Deprecated bool `json:"deprecated,omitempty"`
}

// getZones returns a list of available DNS zones for the authenticated user.
//
//	@Summary		Get available zones
//	@Description	Retrieves a list of DNS zones that the user is allowed to access.
//	@Tags			zones
//	@Accept			json
//	@Produce		json
//	@Security		Bearer
//	@ID				listZones
//	@Success		200	{object}	AvailableZonesResponse	"A list of available zones."
//	@Router			/v1/zones/ [get]
func getZones(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)

		app.Log.Debug("-------------------------------------------------------------------------------")
		app.Log.Debug("🚀 Called with user: ", user.Identity())
		app.Log.Debug("-------------------------------------------------------------------------------")

		zonesWithStatus, err := app.ZoneList(user)
		if err != nil {
			app.Log.Errorf("Error listing zones: %v", err)
			abortErr(c, http.StatusInternalServerError, msg.T("Die eigenen Zonen ließen sich nicht laden.", "Your zones could not be loaded."))
			return
		}

		zones := AvailableZonesResponse{Zones: zonesWithStatus}

		app.Log.Debug("🟢 Returning zones: ", zones)
		c.JSON(http.StatusOK, zones)
	}
}

// ZoneCreatedResponse is the answer of POST /v1/zones/{zone}: the new zone with its TSIG key, wrapped in success.
type ZoneCreatedResponse struct {
	Success *ZoneDataResponse `json:"success"`
}

// ZoneGetResponse is the answer of GET /v1/zones/{zone} as ZoneGet builds it: the zone (with its TSIG key, empty for a read-only token) wrapped in zoneData, next to its owners and shares. A platform service gets only zoneData and externalDnsValuesYaml; a read-only token gets no externalDnsValuesYaml.
type ZoneGetResponse struct {
	ZoneData               ZoneDataResponse  `json:"zoneData"`
	Owners                 []string          `json:"owners,omitempty"`
	Creator                string            `json:"creator,omitempty"`
	Groups                 []string          `json:"groups,omitempty"`
	Via                    map[string]string `json:"via,omitempty"`
	SharingAllowed         bool              `json:"sharing_allowed,omitempty"`
	PlatformServices       []string          `json:"platform_services,omitempty"`
	PlatformSharingAllowed bool              `json:"platform_sharing_allowed,omitempty"`
	ExternalDnsValuesYaml  string            `json:"externalDnsValuesYaml,omitempty"`
}

// getZone retrieves a specific DNS zone.
//
//	@Summary		Get a DNS zone
//	@Description	Retrieves a specific DNS zone by its name. A read-only API token gets the zone without its TSIG key and without externalDnsValuesYaml; format=external-dns is refused for it.
//	@Tags			zones
//	@Accept			json
//	@Produce		json
//	@Security		Bearer
//	@Param		zone	path	string	true	"The name of the zone to retrieve."
//	@Query	  format  string    "The format of the response. If 'external-dns' is specified, the response will be formatted for ExternalDNS."
//	@Success		200	{object}	ZoneGetResponse	"The requested DNS zone in zoneData, with its owners and shares."
//	@Failure		403	{object}	map[string]any	"Not an owner of the zone (code not_owner), or a token that may not read zones (code forbidden)."
//	@Failure		404	{object}	map[string]any	"Zone not found."
//	@Failure		500	{object}	map[string]any	"Internal server error."
//	@ID				getZone
//	@Router			/v1/zones/{zone} [get]
func getZone(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		format := c.Query("format")
		user := c.MustGet(UserDataKey).(*UserClaims)
		externalDnsVersion := c.DefaultQuery("image-version", app.Config.WebServer.ExternalDnsVersion)
		if !dockerTagPattern.MatchString(externalDnsVersion) {
			abortErr(c, http.StatusBadRequest, msg.T("image-version muss ein Docker-Image-Tag sein.", "image-version must be a Docker image tag."))
			return
		}

		// The external-dns values carry the zone's TSIG key, which may write the zone. A read-only token gets the zone without it (see ZoneGet), and no values file at all.
		readOnly := ginweb.IsReadOnly(c)
		if format == "external-dns" && readOnly {
			abortErr(c, http.StatusForbidden, msg.T("Ein Token nur zum Lesen bekommt die external-dns-Konfiguration nicht: Sie enthält den Schlüssel der Zone.", "A read-only token does not get the external-dns configuration: it contains the zone's key."))
			return
		}

		app.Log.Debug("-------------------------------------------------------------------------------")
		app.Log.Debug("🚀 getZone: called with zone: ", zone, " and user: ", user.Identity())
		app.Log.Debug("-------------------------------------------------------------------------------")

		statusCode, returnValue, err := app.ZoneGet(ctx, user, zone, externalDnsVersion, readOnly)

		if err != nil {
			app.Log.Warnf("getZone: zone '%s' error: %w", zone, err)
		}

		if format == "external-dns" && statusCode == http.StatusOK {
			app.Log.Debugf("getZone: format=external-dns for part '%s' requested, transforming response to plain YAML", zone)

			var returnMap map[string]any

			if hMap, ok := returnValue.(gin.H); ok {
				returnMap = map[string]any(hMap)
			} else if genericMap, ok := returnValue.(map[string]any); ok {
				returnMap = genericMap
			} else {
				app.Log.Errorf("getZone: Failed to cast success returnValue (%T) to map[string]any or gin.H", returnValue)
				abortErr(c, http.StatusInternalServerError, msg.T("Interner Fehler: Die Zone kam in einem unerwarteten Format.", "Internal error: The zone came in an unexpected format."))
				return
			}

			yamlValue, exists := returnMap["externalDnsValuesYaml"]
			if !exists {
				app.Log.Errorf("getZone: Key 'externalDnsValuesYaml' missing from successful response map")
				abortErr(c, http.StatusInternalServerError, msg.T("Interner Fehler: Die external-dns-Konfiguration fehlt.", "Internal error: The external-dns configuration is missing."))
				return
			}

			yamlString, ok := yamlValue.(string)
			if !ok {
				app.Log.Errorf("getZone: Failed to cast externalDnsValuesYaml value (%T) to string", yamlValue)
				abortErr(c, http.StatusInternalServerError, msg.T("Interner Fehler: Die external-dns-Konfiguration ist kein Text.", "Internal error: The external-dns configuration is not text."))
				return
			}

			c.String(http.StatusOK, yamlString)
			return
		}

		// Default return for JSON format or any non-200 status code
		app.Log.Debug("🟢 getZoneReturning zone with status ", statusCode)
		writeResult(c, statusCode, returnValue)
	}
}

// postZone creates a new DNS zone.
//
//	@Summary		Create a DNS zone
//	@Description	Creates a new DNS zone with the given name. Refused with 403 when the caller already created (or holds through a group share) as many zones as DNS_MAX_ZONES_PER_USER allows (super admins are exempt). A personal name (pattern with %u or %l) that is already somebody else's zone is not offered; the caller is offered the name with a short hash of their address appended instead (see GET /v1/zones/).
//	@Tags			zones
//	@Accept			json
//	@Produce		json
//	@Security		Bearer
//	@Param		zone	path	string	true	"The name of the zone to create."
//	@Success		201	{object}	ZoneCreatedResponse	"The created DNS zone in success."
//	@Failure		400	{object}	map[string]any	"Bad request."
//	@Failure		403	{object}	map[string]any	"Forbidden (no rule grants the zone, or the limit of zones per person is reached)."
//	@Failure		409	{object}	map[string]any	"Conflict."
//	@Failure		500	{object}	map[string]any	"Internal server error."
//	@ID				createZone
//	@Router			/v1/zones/{zone} [post]
func postZone(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		user := c.MustGet(UserDataKey).(*UserClaims)

		app.Log.Debug("-------------------------------------------------------------------------------")
		app.Log.Debug("🚀 Create zone called for zone: ", zone, " and user: ", user.Identity())
		app.Log.Debug("-------------------------------------------------------------------------------")

		zoneData, err := app.ZoneCreateAuthorized(ctx, user, zone)
		if err != nil {
			app.Log.Warnf("postZone: %v", err)
			app.respondError(c, err)
			return
		}

		app.Log.Debugf("🟢 Created zone '%s'", zone)
		c.JSON(http.StatusCreated, ZoneCreatedResponse{Success: zoneData})
	}
}

// deleteZone deletes a DNS zone.
//
//	@Summary		Delete a DNS zone
//	@Description	Deletes a DNS zone by its name, for all owners. Only the zone's creator, an owner through a group share (or a super admin) may; a co-owner added by address or joined leaves via DELETE /v1/zones/{zone}/owners/{owner} with their own address.
//	@Tags			zones
//	@Security		Bearer
//	@Param		zone	path	string	true	"The name of the zone to delete."
//	@Success		204	"No content."
//	@Failure		403	{object}	map[string]any	"Forbidden."
//	@Failure		500	{object}	map[string]any	"Internal server error."
//	@ID				deleteZone
//	@Router			/v1/zones/{zone} [delete]
func deleteZone(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		zone, ok := zoneParam(c, "zone")
		if !ok {
			return
		}
		user := c.MustGet(UserDataKey).(*UserClaims)

		app.Log.Debug("-------------------------------------------------------------------------------")
		app.Log.Debug("🚀 Delete zone called for zone: ", zone, " and user: ", user.Identity())
		app.Log.Debug("-------------------------------------------------------------------------------")

		if err := app.ZoneDeleteAuthorized(ctx, user, zone); err != nil {
			app.Log.Warnf("deleteZone: %v", err)
			app.respondError(c, err)
			return
		}

		app.Log.Debugf("🟢 Deleted zone '%s'", zone)
		c.Status(http.StatusNoContent)
	}
}
