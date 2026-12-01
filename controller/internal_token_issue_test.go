package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/i18n"
	"github.com/QuantumNous/new-api/model"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func setupInternalTokenTestDB(t *testing.T) {
	t.Helper()
	require.NoError(t, i18n.Init())
	gin.SetMode(gin.TestMode)

	prevDB, prevLogDB := model.DB, model.LOG_DB
	prevMain, prevLog := common.MainDatabaseType(), common.LogDatabaseType()
	prevRedis := common.RedisEnabled
	prevReg := common.RegisterEnabled

	db, err := gorm.Open(sqlite.Open(t.TempDir()+"/internal_token.db?_pragma=busy_timeout(30000)&_pragma=journal_mode(WAL)&_txlock=immediate"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	require.NoError(t, err)
	logDB, err := gorm.Open(sqlite.Open(t.TempDir()+"/internal_token_log.db?_pragma=busy_timeout(30000)&_pragma=journal_mode(WAL)&_txlock=immediate"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	require.NoError(t, err)

	require.NoError(t, db.AutoMigrate(&model.User{}, &model.Token{}, &model.Option{}, &model.UserOAuthBinding{}))
	require.NoError(t, logDB.AutoMigrate(&model.Log{}, &model.AuditLog{}))

	model.DB, model.LOG_DB = db, logDB
	common.SetDatabaseTypes(common.DatabaseTypeSQLite, common.DatabaseTypeSQLite)
	common.RedisEnabled = false
	common.RegisterEnabled = true

	t.Cleanup(func() {
		model.DB, model.LOG_DB = prevDB, prevLogDB
		common.SetDatabaseTypes(prevMain, prevLog)
		common.RedisEnabled = prevRedis
		common.RegisterEnabled = prevReg
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
		if sqlLogDB, err := logDB.DB(); err == nil {
			_ = sqlLogDB.Close()
		}
	})
}

func callInternalTokenEndpoint(handler gin.HandlerFunc, path string, secret string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, path, &buf)
	c.Request.Header.Set("Content-Type", "application/json")
	if secret != "" {
		c.Request.Header.Set("Authorization", "Bearer "+secret)
	}
	handler(c)
	return rec
}

func TestInternalTokenIssueAndRevoke(t *testing.T) {
	setupInternalTokenTestDB(t)

	// 1. Unset secret -> 404 disabled
	t.Setenv(internalTokenSecretEnv, "")
	rec := callInternalTokenEndpoint(InternalEnsureToken, "/internal/tokens/ensure", "any", map[string]string{"sub": "sub-1"})
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// 2. Wrong / missing secret -> 401
	t.Setenv(internalTokenSecretEnv, "secret-xyz")
	rec = callInternalTokenEndpoint(InternalEnsureToken, "/internal/tokens/ensure", "", map[string]string{"sub": "sub-1"})
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	rec = callInternalTokenEndpoint(InternalEnsureToken, "/internal/tokens/ensure", "wrong", map[string]string{"sub": "sub-1"})
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// 3. First-time OIDC user -> auto-created & sk-... token issued
	rec = callInternalTokenEndpoint(InternalEnsureToken, "/internal/tokens/ensure", "secret-xyz", map[string]string{
		"sub":         "kc-sub-alice",
		"username":    "alice",
		"name":        "Alice Zhang",
		"email":       "alice@fxiaoke.com",
		"device_id":   "dev-mac-001",
		"device_name": "MacBook",
	})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var ensureResp struct {
		Success bool `json:"success"`
		Data    struct {
			Key       string `json:"key"`
			TokenName string `json:"token_name"`
			UserID    int    `json:"user_id"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &ensureResp))
	assert.True(t, ensureResp.Success)
	assert.True(t, strings.HasPrefix(ensureResp.Data.Key, "sk-"))
	assert.Equal(t, "magpie-dev-mac-001", ensureResp.Data.TokenName)

	var alice model.User
	require.NoError(t, model.DB.Where("oidc_id = ?", "kc-sub-alice").First(&alice).Error)
	assert.Equal(t, "alice", alice.Username)
	assert.Equal(t, "alice@fxiaoke.com", alice.Email)

	var tok model.Token
	require.NoError(t, model.DB.Where("user_id = ? AND name = ?", alice.Id, "magpie-dev-mac-001").First(&tok).Error)
	assert.True(t, tok.UnlimitedQuota)
	assert.True(t, tok.AllowUserQuotaQuery)

	// 4. Idempotent second ensure with same (sub, device_id) -> same key
	rec2 := callInternalTokenEndpoint(InternalEnsureToken, "/internal/tokens/ensure", "secret-xyz", map[string]string{
		"sub":       "kc-sub-alice",
		"username":  "alice",
		"email":     "alice@fxiaoke.com",
		"device_id": "dev-mac-001",
	})
	require.Equal(t, http.StatusOK, rec2.Code)
	var ensureResp2 struct {
		Data struct {
			Key string `json:"key"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec2.Body.Bytes(), &ensureResp2))
	assert.Equal(t, ensureResp.Data.Key, ensureResp2.Data.Key)

	// 5. Different device_id -> separate token
	recDev2 := callInternalTokenEndpoint(InternalEnsureToken, "/internal/tokens/ensure", "secret-xyz", map[string]string{
		"sub":       "kc-sub-alice",
		"device_id": "dev-linux-002",
	})
	require.Equal(t, http.StatusOK, recDev2.Code)
	var ensureRespDev2 struct {
		Data struct {
			Key       string `json:"key"`
			TokenName string `json:"token_name"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(recDev2.Body.Bytes(), &ensureRespDev2))
	assert.NotEqual(t, ensureResp.Data.Key, ensureRespDev2.Data.Key)
	assert.Equal(t, "magpie-dev-linux-002", ensureRespDev2.Data.TokenName)

	// 6. Pre-existing password user with same email & no oidc_id -> 409 conflict
	pwHash, err := common.Password2Hash("Password123!")
	require.NoError(t, err)
	bob := &model.User{
		Username: "bob_legacy",
		Password: pwHash,
		Email:    "bob@fxiaoke.com",
		AffCode:  "aff-bob",
		Role:     common.RoleCommonUser,
		Status:   common.UserStatusEnabled,
	}
	require.NoError(t, model.DB.Create(bob).Error)

	recConflict := callInternalTokenEndpoint(InternalEnsureToken, "/internal/tokens/ensure", "secret-xyz", map[string]string{
		"sub":       "kc-sub-bob",
		"username":  "bob",
		"email":     "bob@fxiaoke.com",
		"device_id": "dev-1",
	})
	assert.Equal(t, http.StatusConflict, recConflict.Code, recConflict.Body.String())
	assert.Contains(t, recConflict.Body.String(), "OAuthEmailAlreadyTakenError")
	assert.Contains(t, recConflict.Body.String(), "email_already_taken")

	// 7. Disabled OIDC user -> 403
	disabled := &model.User{
		Username: "disabled_user",
		Password: pwHash,
		OidcId:   "kc-sub-disabled",
		Email:    "disabled@fxiaoke.com",
		AffCode:  "aff-dis",
		Role:     common.RoleCommonUser,
		Status:   common.UserStatusDisabled,
	}
	require.NoError(t, model.DB.Create(disabled).Error)
	recDisabled := callInternalTokenEndpoint(InternalEnsureToken, "/internal/tokens/ensure", "secret-xyz", map[string]string{
		"sub":       "kc-sub-disabled",
		"device_id": "dev-1",
	})
	assert.Equal(t, http.StatusForbidden, recDisabled.Code)

	// 8. Revoke device 1 token, then re-ensure -> new key issued
	recRevoke := callInternalTokenEndpoint(InternalRevokeToken, "/internal/tokens/revoke", "secret-xyz", map[string]string{
		"sub":       "kc-sub-alice",
		"device_id": "dev-mac-001",
	})
	require.Equal(t, http.StatusOK, recRevoke.Code, recRevoke.Body.String())
	assert.Contains(t, recRevoke.Body.String(), `"revoked":1`)

	recReissued := callInternalTokenEndpoint(InternalEnsureToken, "/internal/tokens/ensure", "secret-xyz", map[string]string{
		"sub":       "kc-sub-alice",
		"device_id": "dev-mac-001",
	})
	require.Equal(t, http.StatusOK, recReissued.Code)
	var ensureResp3 struct {
		Data struct {
			Key string `json:"key"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(recReissued.Body.Bytes(), &ensureResp3))
	assert.NotEqual(t, ensureResp.Data.Key, ensureResp3.Data.Key)
}
