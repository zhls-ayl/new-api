package controller

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/oauth"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

const internalTokenSecretEnv = "INTERNAL_TOKEN_API_SECRET"

type internalEnsureTokenRequest struct {
	Sub        string `json:"sub"`
	Username   string `json:"username"`
	Name       string `json:"name"`
	Email      string `json:"email"`
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
}

type internalRevokeTokenRequest struct {
	Sub      string `json:"sub"`
	DeviceID string `json:"device_id"`
}

func verifyInternalTokenSecret(c *gin.Context) bool {
	secret := strings.TrimSpace(os.Getenv(internalTokenSecretEnv))
	if secret == "" {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "not found",
		})
		return false
	}

	authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
	if len(authHeader) <= 7 || !strings.EqualFold(authHeader[:7], "Bearer ") {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"code":    "unauthorized",
			"message": "missing or invalid bearer secret",
		})
		return false
	}

	provided := strings.TrimSpace(authHeader[7:])
	if subtle.ConstantTimeCompare([]byte(provided), []byte(secret)) != 1 {
		c.JSON(http.StatusUnauthorized, gin.H{
			"success": false,
			"code":    "unauthorized",
			"message": "invalid internal token secret",
		})
		return false
	}
	return true
}

func internalMagpieTokenName(deviceID string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(deviceID) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
		if b.Len() >= 16 {
			break
		}
	}
	suffix := strings.Trim(b.String(), "-")
	if suffix == "" {
		suffix = "default"
	}
	return "magpie-" + suffix
}

// InternalEnsureToken ensures an OIDC user exists and returns an active device-scoped sk-... token.
func InternalEnsureToken(c *gin.Context) {
	if !verifyInternalTokenSecret(c) {
		return
	}

	var req internalEnsureTokenRequest
	if err := common.DecodeJson(c.Request.Body, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"code":    "bad_request",
			"message": "invalid JSON request body",
		})
		return
	}
	req.Sub = strings.TrimSpace(req.Sub)
	if req.Sub == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"code":    "bad_request",
			"message": "sub is required",
		})
		return
	}

	oauthUser := &oauth.OAuthUser{
		ProviderUserID: req.Sub,
		Username:       strings.TrimSpace(req.Username),
		DisplayName:    strings.TrimSpace(req.Name),
		Email:          strings.TrimSpace(req.Email),
	}

	user, _, err := findOrCreateOAuthUser(c, &oauth.OIDCProvider{}, oauthUser, nil, "")
	if err != nil {
		var takenErr *OAuthEmailAlreadyTakenError
		var deletedErr *OAuthUserDeletedError
		var regDisabledErr *OAuthRegistrationDisabledError
		switch {
		case errors.As(err, &takenErr):
			c.JSON(http.StatusConflict, gin.H{
				"success": false,
				"code":    "email_already_taken",
				"error":   "OAuthEmailAlreadyTakenError",
				"message": takenErr.Error(),
			})
		case errors.As(err, &deletedErr):
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"code":    "user_deleted",
				"message": deletedErr.Error(),
			})
		case errors.As(err, &regDisabledErr):
			c.JSON(http.StatusForbidden, gin.H{
				"success": false,
				"code":    "registration_disabled",
				"message": regDisabledErr.Error(),
			})
		default:
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"code":    "internal_error",
				"message": err.Error(),
			})
		}
		return
	}

	if user.Status != common.UserStatusEnabled {
		c.JSON(http.StatusForbidden, gin.H{
			"success": false,
			"code":    "user_disabled",
			"message": "user account is disabled",
		})
		return
	}

	tokenName := internalMagpieTokenName(req.DeviceID)
	now := common.GetTimestamp()

	var existing model.Token
	findErr := model.DB.
		Where("user_id = ? AND name = ? AND status = ?", user.Id, tokenName, common.TokenStatusEnabled).
		Order("id desc").
		First(&existing).Error
	if findErr == nil && (existing.ExpiredTime == -1 || existing.ExpiredTime > now) {
		if !existing.AllowUserQuotaQuery {
			existing.AllowUserQuotaQuery = true
			if updateErr := existing.Update(); updateErr != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"success": false,
					"code":    "internal_error",
					"message": updateErr.Error(),
				})
				return
			}
		}
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"data": gin.H{
				"key":        "sk-" + existing.Key,
				"token_name": existing.Name,
				"user_id":    user.Id,
			},
		})
		return
	}
	if findErr != nil && !errors.Is(findErr, gorm.ErrRecordNotFound) {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"code":    "internal_error",
			"message": findErr.Error(),
		})
		return
	}

	key, err := common.GenerateKey()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"code":    "internal_error",
			"message": "failed to generate token key",
		})
		return
	}

	cleanToken := model.Token{
		UserId:              user.Id,
		Name:                tokenName,
		Key:                 key,
		Status:              common.TokenStatusEnabled,
		CreatedTime:         now,
		AccessedTime:        now,
		ExpiredTime:         -1,
		UnlimitedQuota:      true,
		AllowUserQuotaQuery: true,
	}
	if err := cleanToken.Insert(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"code":    "internal_error",
			"message": err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"key":        "sk-" + cleanToken.Key,
			"token_name": cleanToken.Name,
			"user_id":    user.Id,
		},
	})
}

// InternalRevokeToken soft-deletes device-scoped Magpie tokens for an OIDC user.
func InternalRevokeToken(c *gin.Context) {
	if !verifyInternalTokenSecret(c) {
		return
	}

	var req internalRevokeTokenRequest
	if err := common.DecodeJson(c.Request.Body, &req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"code":    "bad_request",
			"message": "invalid JSON request body",
		})
		return
	}
	req.Sub = strings.TrimSpace(req.Sub)
	if req.Sub == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"code":    "bad_request",
			"message": "sub is required",
		})
		return
	}

	var user model.User
	if err := (&oauth.OIDCProvider{}).FillUserByProviderID(&user, req.Sub); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"code":    "internal_error",
			"message": err.Error(),
		})
		return
	}
	if user.Id == 0 {
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"revoked": 0,
		})
		return
	}

	tokenName := internalMagpieTokenName(req.DeviceID)
	var tokens []model.Token
	if err := model.DB.Where("user_id = ? AND name = ?", user.Id, tokenName).Find(&tokens).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"code":    "internal_error",
			"message": err.Error(),
		})
		return
	}

	revoked := 0
	for i := range tokens {
		if err := tokens[i].Delete(); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"code":    "internal_error",
				"message": err.Error(),
			})
			return
		}
		revoked++
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"revoked": revoked,
	})
}
