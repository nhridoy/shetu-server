package teams

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/nhridoy/shetu-server/internal/auth"
	"gorm.io/gorm"
)

const (
	auditPageSize    = 50
	maxAuditPageSize = 100
)

type auditPerson struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	Email     string    `json:"email"`
	AvatarURL string    `json:"avatar_url"`
}

type auditEventView struct {
	ID        uint         `json:"id"`
	Action    string       `json:"action"`
	Detail    string       `json:"detail"`
	VaultID   *uuid.UUID   `json:"vault_id"`
	ItemTable string       `json:"item_table"`
	ItemID    *uuid.UUID   `json:"item_id"`
	Count     int          `json:"count"`
	CreatedAt time.Time    `json:"created_at"`
	LastAt    time.Time    `json:"last_at"`
	Actor     auditPerson  `json:"actor"`
	Subject   *auditPerson `json:"subject"`
}

// registerAuditRoutes serves a team's audit log to its owner and admins, newest first.
// Names come from the users table at read time; a deleted account has an empty name.
func registerAuditRoutes(protected *gin.RouterGroup, db *gorm.DB) {
	protected.GET("/teams/:id/audit", func(c *gin.Context) {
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
		limit := auditPageSize
		if n, err := strconv.Atoi(c.Query("limit")); err == nil && n > 0 {
			limit = min(n, maxAuditPageSize)
		}
		q := db.Table("team_audit_events AS e").
			Select(`e.id, e.action, e.detail, e.vault_id, e.item_table, e.item_id, e.count, e.created_at, e.last_at,
				e.actor_id, COALESCE(a.full_name, '') AS actor_name, COALESCE(a.email, '') AS actor_email, COALESCE(a.avatar_url, '') AS actor_avatar,
				e.subject_user_id, COALESCE(s.full_name, '') AS subject_name, COALESCE(s.email, '') AS subject_email, COALESCE(s.avatar_url, '') AS subject_avatar`).
			Joins("LEFT JOIN users a ON a.id = e.actor_id").
			Joins("LEFT JOIN users s ON s.id = e.subject_user_id").
			Where("e.team_id = ?", teamID)
		if before, err := strconv.ParseUint(c.Query("before"), 10, 64); err == nil {
			q = q.Where("e.id < ?", before)
		}
		var rows []struct {
			ID                                       uint
			Action, Detail, ItemTable                string
			VaultID, ItemID, SubjectUserID           *uuid.UUID
			Count                                    int
			CreatedAt, LastAt                        time.Time
			ActorID                                  uuid.UUID
			ActorName, ActorEmail, ActorAvatar       string
			SubjectName, SubjectEmail, SubjectAvatar string
		}
		if err := q.Order("e.id DESC").Limit(limit + 1).Scan(&rows).Error; err != nil {
			auth.Error(c, http.StatusInternalServerError, "AUDIT_LIST_FAILED", "could not list team activity")
			return
		}
		var next *uint
		if len(rows) > limit {
			rows = rows[:limit]
			id := rows[limit-1].ID
			next = &id
		}
		events := make([]auditEventView, len(rows))
		for i, r := range rows {
			events[i] = auditEventView{ID: r.ID, Action: r.Action, Detail: r.Detail, VaultID: r.VaultID, ItemTable: r.ItemTable,
				ItemID: r.ItemID, Count: r.Count, CreatedAt: r.CreatedAt, LastAt: r.LastAt,
				Actor: auditPerson{ID: r.ActorID, Name: r.ActorName, Email: r.ActorEmail, AvatarURL: r.ActorAvatar}}
			if r.SubjectUserID != nil {
				events[i].Subject = &auditPerson{ID: *r.SubjectUserID, Name: r.SubjectName, Email: r.SubjectEmail, AvatarURL: r.SubjectAvatar}
			}
		}
		auth.Success(c, http.StatusOK, gin.H{"events": events, "next": next})
	})
}
