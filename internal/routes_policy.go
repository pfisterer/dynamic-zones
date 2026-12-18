package app

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/pfisterer/cloud-self-service-golib/msg"
)

type ZoneResponse struct {
	// The DNS zone name (e.g., "my-user.users.example.com")
	Zone string `json:"zone"`
	// The zone name from which on this nameserver is authoritative (e.g., "users.example.com")
	ZoneSOA string `json:"zone_soa"`
	// Whether the owner may create delegated subzones under this zone.
	AllowSubdomains bool `json:"allow_subdomains"`
	// Whether this zone may be shared with additional owners (and policy-entitled
	// users auto-join). Comes from the governing policy rule.
	SharingAllowed bool `json:"sharing_allowed"`
	// PlatformSharingAllowed: whether owners may share this zone with a platform service (GET /v1/platform/services); the governing rule's kill switch platform_sharing_disabled turns it off.
	PlatformSharingAllowed bool `json:"platform_sharing_allowed"`
	// Subzone marks a zone reached through a parent the caller holds (allow_subdomains) rather than granted by a rule directly. ZoneCreate requires the caller to own that parent, because creating the subzone writes its delegation into the parent.
	Subzone bool `json:"-"`
	// Deprecated: the zone comes only from a deprecated rule. An existing zone keeps working; a new one cannot be created or joined.
	Deprecated bool `json:"deprecated,omitempty"`
}

// CreatePolicyApiGroup sets up the /policies API group and its routes.
func CreatePolicyApiGroup(group *gin.RouterGroup, app *AppData) *gin.RouterGroup {
	// Assuming the group is mounted at /v1/policies
	group.GET("/policies/rules", listPolicyRules(app))
	group.POST("/policies/rules", createPolicyRule(app))
	group.PUT("/policies/rules/:id", updatePolicyRule(app))
	group.DELETE("/policies/rules/:id", deletePolicyRule(app))

	// Delegation policies (super-admin only) — grant users the right to manage
	// policy rules for specific zones.
	group.GET("/policies/delegations", listDelegations(app))
	group.POST("/policies/delegations", createDelegation(app))
	group.PUT("/policies/delegations/:id", updateDelegation(app))
	group.DELETE("/policies/delegations/:id", deleteDelegation(app))

	// Orphaned zones (super-admin only): zones no longer covered by any policy.
	group.GET("/policies/orphaned-zones", listOrphanedZones(app))
	group.DELETE("/policies/orphaned-zones/:zone", deleteOrphanedZone(app))

	return group
}

// listPolicyRules lists all policy rules.
// @Summary List policy rules
// @Description List all DNS policy rules. Non-SuperAdmins only see rules matching their user filter.
// @Tags policies
// @Produce json
// @Success 200 {object} PolicyRulesResponse "List of policy rules"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security ApiKeyAuth
// @ID listPolicyRules
// @Router /v1/policies/rules [get]
func listPolicyRules(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)
		response, err := app.PolicyGetAllUserRules(user)

		if err != nil {
			app.Log.Warnf("Failed to retrieve policy rules for user %s: %v", user.Identity(), err)
			abortErr(c, http.StatusInternalServerError, msg.T("Die Regeln ließen sich nicht laden.", "The rules could not be loaded."))
			return
		}

		// Return the rules
		c.JSON(http.StatusOK, *response)
	}
}

// createPolicyRule creates a new policy rule.
// @Summary Create a policy rule
// @Description Creates a new DNS policy rule. Requires being a super-admin or holding a delegation that covers the rule's zone_soa.
// @Tags policies
// @Accept json
// @Produce json
// @Param rule body PolicyRuleRequest true "Policy rule payload"
// @Success 201 {object} PolicyRule "The newly created policy rule"
// @Failure 400 {object} map[string]string "Invalid request or validation error"
// @Failure 403 {object} map[string]string "Forbidden: Not a SuperAdmin"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security ApiKeyAuth
// @ID createPolicyRule
// @Router /v1/policies/rules [post]
func createPolicyRule(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)

		// Unmarshal and validate request body
		var req PolicyRuleRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			abortErr(c, http.StatusBadRequest, msg.T("Ungültige Anfrage.", "Invalid request."))
			return
		}

		// Authorize: super-admin, or a delegation covering the rule's zone.
		if allowed, err := app.userCanManageZoneSoa(user, req.ZoneSoa); err != nil {
			abortErr(c, http.StatusInternalServerError, msg.T("Die Berechtigung ließ sich nicht prüfen.", "The permission could not be checked."))
			return
		} else if !allowed {
			abortErr(c, http.StatusForbidden, msg.T("Keine Berechtigung, die Regeln dieser Zone zu verwalten.", "No permission to manage the rules of this zone."))
			return
		}

		// Create Policy
		createdRule, err := app.PolicyCreateRule(req)
		if err != nil {
			app.respondError(c, err)
			return
		}

		c.JSON(http.StatusCreated, createdRule)
	}
}

// updatePolicyRule updates an existing policy rule.
// @Summary Update a policy rule
// @Description Updates an existing DNS policy rule by ID. Requires rights (super-admin or delegation) on BOTH the rule's current zone_soa and the new one, so a rule cannot be moved out of the caller's scope.
// @Tags policies
// @Accept json
// @Produce json
// @Param id path int true "Rule ID"
// @Param rule body PolicyRuleRequest true "Policy rule payload"
// @Success 200 {object} PolicyRule "The updated policy rule"
// @Failure 400 {object} map[string]string "Invalid rule ID, request payload, or validation error"
// @Failure 403 {object} map[string]string "Forbidden: Not a SuperAdmin"
// @Failure 404 {object} map[string]string "Rule not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security ApiKeyAuth
// @ID updatePolicyRule
// @Router /v1/policies/rules/{id} [put]
func updatePolicyRule(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)

		// Get rule ID to update from path
		idStr := c.Param("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			abortErr(c, http.StatusBadRequest, msg.T("Ungültige Regel-ID.", "Invalid rule ID."))
			return
		}

		// Unmarshal and validate the request
		var req PolicyRuleRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			abortErr(c, http.StatusBadRequest, msg.T("Ungültige Anfrage.", "Invalid request."))
			return
		}

		// Authorize: the user must be allowed to manage BOTH the rule's current
		// zone and the new zone (so a rule cannot be moved out of scope).
		existing, err := app.Storage.PolicyGetByID(id)
		if err != nil {
			abortErr(c, http.StatusNotFound, msg.T("Die Regel gibt es nicht.", "The rule does not exist."))
			return
		}
		okOld, err1 := app.userCanManageZoneSoa(user, existing.ZoneSoa)
		okNew, err2 := app.userCanManageZoneSoa(user, req.ZoneSoa)
		if err1 != nil || err2 != nil {
			abortErr(c, http.StatusInternalServerError, msg.T("Die Berechtigung ließ sich nicht prüfen.", "The permission could not be checked."))
			return
		}
		if !okOld || !okNew {
			abortErr(c, http.StatusForbidden, msg.T("Keine Berechtigung, die Regeln dieser Zone zu verwalten.", "No permission to manage the rules of this zone."))
			return
		}

		// Update the rule
		updatedRule, err := app.PolicyUpdateRule(id, req)
		if err != nil {
			app.respondError(c, err)
			return
		}

		c.JSON(http.StatusOK, updatedRule)
	}
}

// deletePolicyRule deletes a policy rule.
// @Summary Delete a policy rule
// @Description Deletes a DNS policy rule by ID. Requires being a super-admin or holding a delegation that covers the rule's zone_soa. Zones the rule granted become orphaned, not deleted.
// @Tags policies
// @Produce json
// @Param id path int true "Rule ID"
// @Success 200 {object} map[string]string "Rule successfully deleted"
// @Failure 400 {object} map[string]string "Invalid rule ID"
// @Failure 403 {object} map[string]string "Forbidden: Not a SuperAdmin"
// @Failure 404 {object} map[string]string "Rule not found"
// @Failure 500 {object} map[string]string "Internal server error"
// @Security ApiKeyAuth
// @ID deletePolicyRule
// @Router /v1/policies/rules/{id} [delete]
func deletePolicyRule(app *AppData) gin.HandlerFunc {
	return func(c *gin.Context) {
		user := c.MustGet(UserDataKey).(*UserClaims)

		// Get rule ID to delete from path
		idStr := c.Param("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			abortErr(c, http.StatusBadRequest, msg.T("Ungültige Regel-ID.", "Invalid rule ID."))
			return
		}

		// Authorize: super-admin, or a delegation covering the rule's zone.
		existing, err := app.Storage.PolicyGetByID(id)
		if err != nil {
			abortErr(c, http.StatusNotFound, msg.T("Die Regel gibt es nicht.", "The rule does not exist."))
			return
		}
		if allowed, err := app.userCanManageZoneSoa(user, existing.ZoneSoa); err != nil {
			abortErr(c, http.StatusInternalServerError, msg.T("Die Berechtigung ließ sich nicht prüfen.", "The permission could not be checked."))
			return
		} else if !allowed {
			abortErr(c, http.StatusForbidden, msg.T("Keine Berechtigung, die Regeln dieser Zone zu verwalten.", "No permission to manage the rules of this zone."))
			return
		}

		// Delete the rule
		err = app.PolicyDeleteRule(id)
		if err != nil {
			app.respondError(c, err)
			return
		}

		c.JSON(http.StatusOK, gin.H{"status": "deleted"})
	}
}

// --- Validation Helpers
