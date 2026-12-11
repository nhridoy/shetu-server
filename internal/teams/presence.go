package teams

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/auth"
	"github.com/nhridoy/shetu-server/internal/live"
	"github.com/nhridoy/shetu-server/internal/models"
	"gorm.io/gorm"
)

const (
	maxPresenceHosts  = 50
	maxPresenceItemID = 64
)

// activeTeamIDs is every team the user is an active member of.
func activeTeamIDs(db *gorm.DB, user uuid.UUID) []uuid.UUID {
	var ids []uuid.UUID
	db.Model(&models.TeamMember{}).Where("user_id = ? AND state = ?", user, "active").Pluck("team_id", &ids)
	return ids
}

// teammates is the user plus the active members of every team the user is in; nil if none.
func teammates(db *gorm.DB, user uuid.UUID) []uuid.UUID {
	teams := activeTeamIDs(db, user)
	if len(teams) == 0 {
		return nil
	}
	var users []uuid.UUID
	db.Model(&models.TeamMember{}).Where("team_id IN ? AND state = ?", teams, "active").Distinct().Pluck("user_id", &users)
	return users
}

// WatchPresence signals a user's teammates whenever that user's presence on hub changes.
func WatchPresence(db *gorm.DB, hub *live.Hub) {
	hub.Presence.Configure(func(user uuid.UUID) {
		if users := teammates(db, user); len(users) > 0 {
			hub.Publish(users, live.KindPresence, "")
		}
	}, 0)
}

type presenceReport struct {
	Visible bool           `json:"visible"`
	Hosts   []live.HostRef `json:"hosts"`
}

type memberPresenceView struct {
	UserID uuid.UUID      `json:"user_id"`
	Online bool           `json:"online"`
	Hosts  []live.HostRef `json:"hosts"`
}

// registerPresenceRoutes must stay outside notifyAfterTeamWrite: a report is not a team change
// and must not make every teammate sync.
func registerPresenceRoutes(protected *gin.RouterGroup, db *gorm.DB) {
	protected.PUT("/me/presence", func(c *gin.Context) {
		actor, ok := userID(c)
		if !ok {
			auth.Error(c, http.StatusUnauthorized, "UNAUTHORIZED", "login required")
			return
		}
		var body presenceReport
		if err := c.ShouldBindJSON(&body); err != nil {
			auth.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "invalid presence")
			return
		}
		if len(body.Hosts) > maxPresenceHosts {
			auth.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "too many hosts")
			return
		}
		vaultIDs := make([]uuid.UUID, 0, len(body.Hosts))
		for _, h := range body.Hosts {
			if h.ItemID == "" || len(h.ItemID) > maxPresenceItemID {
				auth.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "invalid host id")
				return
			}
			vaultIDs = append(vaultIDs, h.VaultID)
		}
		// Only hosts in vaults of the caller's own teams; anything else is dropped.
		var allowed []uuid.UUID
		if teams := activeTeamIDs(db, actor); len(vaultIDs) > 0 && len(teams) > 0 {
			if err := db.Model(&models.Vault{}).Where("id IN ? AND team_id IN ? AND deleted_at IS NULL", vaultIDs, teams).
				Pluck("id", &allowed).Error; err != nil {
				auth.Error(c, http.StatusInternalServerError, "PRESENCE_FAILED", "could not check vaults")
				return
			}
		}
		hosts := make([]live.HostRef, 0, len(body.Hosts))
		for _, h := range body.Hosts {
			for _, v := range allowed {
				if h.VaultID == v {
					hosts = append(hosts, h)
					break
				}
			}
		}
		live.Default.Presence.Report(actor, c.GetString("device_id"), body.Visible, hosts)
		c.Status(http.StatusNoContent)
	})

	protected.GET("/teams/:id/presence", func(c *gin.Context) {
		actor, ok := userID(c)
		if !ok {
			auth.Error(c, http.StatusUnauthorized, "UNAUTHORIZED", "login required")
			return
		}
		teamID, err := uuid.Parse(c.Param("id"))
		if err != nil {
			auth.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "invalid team ID")
			return
		}
		role, err := RoleFor(db, teamID, actor)
		if err != nil {
			auth.Error(c, http.StatusInternalServerError, "TEAM_LOOKUP_FAILED", "team lookup failed")
			return
		}
		if role == "" {
			auth.Error(c, http.StatusForbidden, "FORBIDDEN", "team membership required")
			return
		}
		var members, vaults []uuid.UUID
		if err := db.Model(&models.TeamMember{}).Where("team_id = ? AND state = ?", teamID, "active").Pluck("user_id", &members).Error; err != nil {
			auth.Error(c, http.StatusInternalServerError, "PRESENCE_FAILED", "could not list members")
			return
		}
		if err := db.Model(&models.Vault{}).Where("team_id = ? AND deleted_at IS NULL", teamID).Pluck("id", &vaults).Error; err != nil {
			auth.Error(c, http.StatusInternalServerError, "PRESENCE_FAILED", "could not list vaults")
			return
		}
		inTeam := map[uuid.UUID]bool{}
		for _, v := range vaults {
			inTeam[v] = true
		}
		out := make([]memberPresenceView, 0, len(members))
		for _, m := range members {
			online, hosts := live.Default.Presence.Snapshot(m)
			view := memberPresenceView{UserID: m, Online: online, Hosts: []live.HostRef{}}
			for _, h := range hosts {
				if inTeam[h.VaultID] {
					view.Hosts = append(view.Hosts, h)
				}
			}
			out = append(out, view)
		}
		auth.Success(c, http.StatusOK, out)
	})
}
