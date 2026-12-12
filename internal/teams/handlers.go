package teams

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/audit"
	"github.com/nhridoy/shetu-server/internal/auth"
	"github.com/nhridoy/shetu-server/internal/models"
	"github.com/nhridoy/shetu-server/internal/policy"
	teamsync "github.com/nhridoy/shetu-server/internal/sync"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Far above the largest valid update (a name, the IP ranges and 50 forward rules).
const teamPatchMaxBody = 64 << 10

func userID(c *gin.Context) (uuid.UUID, bool) {
	value, ok := c.Get("user_id")
	if !ok {
		return uuid.Nil, false
	}
	id, ok := value.(uuid.UUID)
	return id, ok && id != uuid.Nil
}

func RegisterRoutes(protected *gin.RouterGroup, db *gorm.DB) {
	// The batched team sync is also every app's poll; it signals only for accepted writes.
	registerTeamSyncRoute(protected, db)
	registerPresenceRoutes(protected, db)
	protected = protected.Group("", notifyAfterTeamWrite(db))
	registerInviteRoutes(protected, db)
	registerVaultRoutes(protected, db)
	registerMemberRoutes(protected, db)
	registerRotationRoutes(protected, db)
	registerAuditRoutes(protected, db)
	protected.PATCH("/teams/:id", func(c *gin.Context) {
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
		if role != "owner" && role != "admin" {
			auth.Error(c, http.StatusForbidden, "FORBIDDEN", "team management required")
			return
		}
		var request struct {
			Name             *string   `json:"name"`
			RequireTwoFactor *bool     `json:"require_two_factor"`
			AllowedIPs       *[]string `json:"allowed_ips"`
			KeysOnly         *bool     `json:"keys_only"`
			RequireJumpHost  *bool     `json:"require_jump_host"`
			BlockExport      *bool     `json:"block_export"`
			RestrictForwards *bool     `json:"restrict_forwards"`
			ForwardAllowList *[]string `json:"forward_allow_list"`
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, teamPatchMaxBody)
		bindErr := c.ShouldBindJSON(&request)
		if _, ok := errors.AsType[*http.MaxBytesError](bindErr); ok {
			auth.Error(c, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "team update exceeds 64 KiB")
			return
		}
		if bindErr != nil || (request.Name == nil && request.RequireTwoFactor == nil && request.AllowedIPs == nil &&
			request.KeysOnly == nil && request.RequireJumpHost == nil && request.BlockExport == nil && request.RestrictForwards == nil && request.ForwardAllowList == nil) {
			auth.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "nothing to change")
			return
		}
		now := models.CanonicalUTCMillis(time.Now())
		updates := map[string]any{"updated_at": now}
		events := []models.TeamAuditEvent{}
		if request.Name != nil {
			name := strings.TrimSpace(*request.Name)
			if name == "" || len(name) > 120 {
				auth.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "invalid team name")
				return
			}
			updates["name"] = name
			events = append(events, models.TeamAuditEvent{TeamID: teamID, ActorID: actor, Action: audit.TeamRenamed, Detail: name})
		}
		if on := request.RequireTwoFactor; on != nil {
			if *on {
				// The one turning it on must meet it; turning it off never needs it.
				has, err := policy.HasTwoFactor(db, actor)
				if err != nil {
					auth.Error(c, http.StatusInternalServerError, "TEAM_UPDATE_FAILED", "could not update team")
					return
				}
				if !has {
					auth.Error(c, http.StatusConflict, "TWO_FACTOR_NEEDED", "turn on two-factor for your own account first")
					return
				}
			}
		}
		var allowedIPs string
		if request.AllowedIPs != nil {
			list, err := policy.ParseAllowList(*request.AllowedIPs)
			if err != nil {
				auth.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
				return
			}
			allowedIPs = strings.Join(list, "\n")
			// The one setting a list must be inside it; clearing it never needs that.
			if ip := c.ClientIP(); !policy.AllowedFrom(allowedIPs, ip) {
				auth.Error(c, http.StatusConflict, "IP_NOT_IN_LIST", "add the address you are using now ("+ip+") to the list")
				return
			}
		}
		var forwardAllowList string
		if request.ForwardAllowList != nil {
			list, err := policy.ParseForwardList(*request.ForwardAllowList)
			if err != nil {
				auth.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", err.Error())
				return
			}
			forwardAllowList = strings.Join(list, "\n")
		}
		if err := db.Transaction(func(tx *gorm.DB) error {
			// Team row first, then the actor's membership: the order account purge takes them, so the two can't deadlock.
			// Both stay locked until commit: concurrent rule changes compare against the saved value, and a demotion or removal waits.
			var current models.Team
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("require_two_factor", "allowed_ips", "keys_only", "require_jump_host", "block_export", "restrict_forwards", "forward_allow_list").Where("id = ? AND deleted_at IS NULL", teamID).Take(&current).Error; err != nil {
				return err
			}
			role, err := RoleFor(tx.Clauses(clause.Locking{Strength: "UPDATE"}), teamID, actor)
			if err != nil {
				return err
			}
			if role != "owner" && role != "admin" {
				return errMemberPermission
			}
			if on := request.RequireTwoFactor; on != nil {
				// Only a real change is recorded, so retries don't fill the activity log.
				if current.RequireTwoFactor != *on {
					updates["require_two_factor"] = *on
					detail := "require_two_factor=off"
					if *on {
						detail = "require_two_factor=on"
					}
					events = append(events, models.TeamAuditEvent{TeamID: teamID, ActorID: actor, Action: audit.PolicyChanged, Detail: detail})
				}
			}
			if request.AllowedIPs != nil && current.AllowedIPs != allowedIPs {
				updates["allowed_ips"] = allowedIPs
				detail := "allowed_ips=off"
				if allowedIPs != "" {
					detail = fmt.Sprintf("allowed_ips=%d", strings.Count(allowedIPs, "\n")+1)
				}
				events = append(events, models.TeamAuditEvent{TeamID: teamID, ActorID: actor, Action: audit.PolicyChanged, Detail: detail})
			}
			for _, rule := range []struct {
				column  string
				want    *bool
				current bool
			}{
				{"keys_only", request.KeysOnly, current.KeysOnly},
				{"require_jump_host", request.RequireJumpHost, current.RequireJumpHost},
				{"block_export", request.BlockExport, current.BlockExport},
			} {
				if rule.want != nil && *rule.want != rule.current {
					updates[rule.column] = *rule.want
					events = append(events, models.TeamAuditEvent{TeamID: teamID, ActorID: actor, Action: audit.PolicyChanged, Detail: rule.column + "=" + onOff(*rule.want)})
				}
			}
			// A list sent alone turns the restriction on; restrict_forwards=false lifts it and keeps the list.
			restrict, list := current.RestrictForwards, current.ForwardAllowList
			if request.ForwardAllowList != nil {
				restrict, list = true, forwardAllowList
			}
			if request.RestrictForwards != nil {
				restrict = *request.RestrictForwards
			}
			if restrict != current.RestrictForwards || list != current.ForwardAllowList {
				updates["restrict_forwards"], updates["forward_allow_list"] = restrict, list
				entries := len(strings.FieldsFunc(list, func(r rune) bool { return r == '\n' }))
				detail := fmt.Sprintf("forwards=%d", entries)
				if !restrict && current.RestrictForwards {
					detail = "forwards=off"
				} else if !restrict {
					// The saved list changed while the restriction stays lifted.
					detail = fmt.Sprintf("forward_list=%d", entries)
				}
				events = append(events, models.TeamAuditEvent{TeamID: teamID, ActorID: actor, Action: audit.PolicyChanged, Detail: detail})
			}
			res := tx.Model(&models.Team{}).Where("id = ? AND deleted_at IS NULL", teamID).Updates(updates)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return gorm.ErrRecordNotFound
			}
			for _, event := range events {
				if err := audit.Record(tx, event); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				auth.Error(c, http.StatusNotFound, "TEAM_NOT_FOUND", "team not found")
				return
			}
			if errors.Is(err, errMemberPermission) {
				auth.Error(c, http.StatusForbidden, "FORBIDDEN", "team management required")
				return
			}
			auth.Error(c, http.StatusInternalServerError, "TEAM_UPDATE_FAILED", "could not update team")
			return
		}
		var team models.Team
		if err := db.First(&team, "id = ?", teamID).Error; err != nil {
			auth.Error(c, http.StatusNotFound, "TEAM_NOT_FOUND", "team not found")
			return
		}
		auth.Success(c, http.StatusOK, team)
	})
	protected.DELETE("/teams/:id", func(c *gin.Context) {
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
		if role != "owner" {
			auth.Error(c, http.StatusForbidden, "FORBIDDEN", "only the owner can delete this team")
			return
		}
		now := models.CanonicalUTCMillis(time.Now())
		err = teamsync.WithMutationBarrier(func() error {
			return db.Transaction(func(tx *gorm.DB) error {
				// Team row first, like rule changes and account purge, so they can't deadlock.
				if err := tx.Model(&models.Team{}).Where("id = ? AND deleted_at IS NULL", teamID).
					Updates(map[string]any{"deleted_at": now, "updated_at": now}).Error; err != nil {
					return err
				}
				if err := tx.Model(&models.Vault{}).Where("team_id = ? AND deleted_at IS NULL", teamID).Update("deleted_at", now).Error; err != nil {
					return err
				}
				return tx.Model(&models.TeamMember{}).Where("team_id = ?", teamID).Updates(map[string]any{"state": "removed", "updated_at": now}).Error
			})
		})
		if err != nil {
			auth.Error(c, http.StatusInternalServerError, "TEAM_DELETE_FAILED", "could not delete team")
			return
		}
		c.Status(http.StatusNoContent)
	})
	protected.GET("/teams/:id/members", func(c *gin.Context) {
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
		var members []models.TeamMember
		if err := db.Where("team_id = ? AND state = ?", teamID, "active").Order("created_at, id").Find(&members).Error; err != nil {
			auth.Error(c, http.StatusInternalServerError, "MEMBER_LIST_FAILED", "could not list members")
			return
		}
		type memberView struct {
			ID          uuid.UUID `json:"id"`
			UserID      uuid.UUID `json:"user_id"`
			Email       string    `json:"email"`
			Username    string    `json:"username"`
			AvatarURL   string    `json:"avatar_url,omitempty"`
			Role        string    `json:"role"`
			JoinedAt    string    `json:"joined_at"`
			PublicKey   string    `json:"public_key"`
			Fingerprint string    `json:"fingerprint"`
		}
		result := make([]memberView, 0, len(members))
		for _, member := range members {
			var user models.User
			if err := db.Select("id", "email", "full_name", "avatar_url", "public_key").First(&user, "id = ?", member.UserID).Error; err != nil {
				auth.Error(c, http.StatusInternalServerError, "MEMBER_LIST_FAILED", "could not list members")
				return
			}
			view := memberView{ID: member.ID, UserID: user.ID, Email: user.Email, Username: user.FullName,
				AvatarURL: user.AvatarURL, Role: member.Role, JoinedAt: member.CreatedAt}
			if user.PublicKey != nil {
				view.PublicKey = *user.PublicKey
				view.Fingerprint, _ = FingerprintPublicKey(*user.PublicKey)
			}
			result = append(result, view)
		}
		auth.Success(c, http.StatusOK, result)
	})
	protected.POST("/teams", func(c *gin.Context) {
		ownerID, ok := userID(c)
		if !ok {
			auth.Error(c, http.StatusUnauthorized, "UNAUTHORIZED", "login required")
			return
		}
		var request struct {
			Name string `json:"name"`
		}
		if err := c.ShouldBindJSON(&request); err != nil {
			auth.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "invalid team name")
			return
		}
		name := strings.TrimSpace(request.Name)
		if name == "" || len(name) > 120 {
			auth.Error(c, http.StatusBadRequest, "VALIDATION_ERROR", "invalid team name")
			return
		}
		team := models.Team{ID: uuid.New(), OwnerID: ownerID, Name: name}
		err := db.Transaction(func(tx *gorm.DB) error {
			if err := tx.Create(&team).Error; err != nil {
				return err
			}
			member := models.TeamMember{ID: uuid.New(), TeamID: team.ID, UserID: ownerID, Role: "owner", State: "active"}
			if err := tx.Create(&member).Error; err != nil {
				return err
			}
			return audit.Record(tx, models.TeamAuditEvent{TeamID: team.ID, ActorID: ownerID, Action: audit.TeamCreated, Detail: team.Name})
		})
		if err != nil {
			auth.Error(c, http.StatusInternalServerError, "TEAM_CREATE_FAILED", "could not create team")
			return
		}
		auth.Success(c, http.StatusCreated, team)
	})
	protected.GET("/teams", func(c *gin.Context) {
		memberID, ok := userID(c)
		if !ok {
			auth.Error(c, http.StatusUnauthorized, "UNAUTHORIZED", "login required")
			return
		}
		teams := make([]models.Team, 0)
		err := db.Model(&models.Team{}).Joins("JOIN team_members ON team_members.team_id = teams.id").
			Where("team_members.user_id = ? AND team_members.state = ? AND teams.deleted_at IS NULL", memberID, "active").
			Order("teams.name, teams.id").Find(&teams).Error
		if err != nil {
			auth.Error(c, http.StatusInternalServerError, "TEAM_LIST_FAILED", "could not list teams")
			return
		}
		auth.Success(c, http.StatusOK, teams)
	})
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}
