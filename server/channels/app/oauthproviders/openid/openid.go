// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

package oauthopenid

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/shared/mlog"
	"github.com/mattermost/mattermost/server/public/shared/request"
	"github.com/mattermost/mattermost/server/v8/einterfaces"
)

type OpenIDProvider struct {
}

// OpenIDUser represents standard claims from OpenID Connect UserInfo response.
// Spec: https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims
type OpenIDUser struct {
	Sub               string `json:"sub"`
	Name              string `json:"name"`
	GivenName         string `json:"given_name"`
	FamilyName        string `json:"family_name"`
	MiddleName        string `json:"middle_name"`
	Nickname          string `json:"nickname"`
	PreferredUsername string `json:"preferred_username"`
	Email             string `json:"email"`
	EmailVerified     bool   `json:"email_verified"`
	Picture           string `json:"picture"`
	Locale            string `json:"locale"`
	ZoneInfo          string `json:"zoneinfo"`
}

type OpenIDClaims struct {
	OpenIDUser
	Iss string `json:"iss"`
	Aud string `json:"aud"`
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
}

func init() {
	provider := &OpenIDProvider{}
	einterfaces.RegisterOAuthProvider(model.ServiceOpenid, provider)
}

func userFromOpenIDUser(logger mlog.LoggerIFace, oiu *OpenIDUser) *model.User {
	user := &model.User{}

	username := oiu.PreferredUsername
	if username == "" {
		username = oiu.Nickname
	}
	if username == "" && oiu.Email != "" {
		parts := strings.Split(oiu.Email, "@")
		username = parts[0]
	}
	if username == "" {
		username = oiu.Sub
	}
	user.Username = model.CleanUsername(logger, username)

	if oiu.GivenName != "" || oiu.FamilyName != "" {
		user.FirstName = oiu.GivenName
		user.LastName = oiu.FamilyName
	} else if oiu.Name != "" {
		splitName := strings.Split(oiu.Name, " ")
		if len(splitName) == 2 {
			user.FirstName = splitName[0]
			user.LastName = splitName[1]
		} else if len(splitName) >= 2 {
			user.FirstName = splitName[0]
			user.LastName = strings.Join(splitName[1:], " ")
		} else {
			user.FirstName = oiu.Name
		}
	}

	user.Email = strings.ToLower(oiu.Email)
	user.AuthData = &oiu.Sub
	user.AuthService = model.ServiceOpenid

	if oiu.Locale != "" {
		user.Locale = oiu.Locale
	}

	return user
}

func openIDUserFromJSON(data io.Reader) (*OpenIDUser, error) {
	decoder := json.NewDecoder(data)
	var oiu OpenIDUser
	err := decoder.Decode(&oiu)
	if err != nil {
		return nil, err
	}
	return &oiu, nil
}

func (oiu *OpenIDUser) IsValid() error {
	if oiu.Sub == "" {
		return errors.New("user sub (subject identifier) cannot be empty")
	}

	if oiu.Email == "" {
		return errors.New("user email should not be empty")
	}

	return nil
}

func (op *OpenIDProvider) GetUserFromJSON(rctx request.CTX, data io.Reader, tokenUser *model.User) (*model.User, error) {
	oiu, err := openIDUserFromJSON(data)
	if err != nil {
		return nil, err
	}
	if err = oiu.IsValid(); err != nil {
		return nil, err
	}

	return userFromOpenIDUser(rctx.Logger(), oiu), nil
}

func (op *OpenIDProvider) GetSSOSettings(_ request.CTX, config *model.Config, service string) (*model.SSOSettings, error) {
	return &config.OpenIdSettings, nil
}

func (op *OpenIDProvider) GetUserFromIdToken(rctx request.CTX, idToken string) (*model.User, error) {
	if idToken == "" {
		return nil, nil
	}

	claims, err := parseJWTClaims(idToken)
	if err != nil {
		rctx.Logger().Warn("Failed to parse ID token claims", mlog.Err(err))
		return nil, err
	}

	oiu := &OpenIDUser{
		Sub:               claims.Sub,
		Name:              claims.Name,
		GivenName:         claims.GivenName,
		FamilyName:        claims.FamilyName,
		MiddleName:        claims.MiddleName,
		Nickname:          claims.Nickname,
		PreferredUsername: claims.PreferredUsername,
		Email:             claims.Email,
		EmailVerified:     claims.EmailVerified,
		Picture:           claims.Picture,
		Locale:            claims.Locale,
		ZoneInfo:          claims.ZoneInfo,
	}

	if oiu.Sub == "" {
		return nil, errors.New("id_token missing required 'sub' claim")
	}

	return userFromOpenIDUser(rctx.Logger(), oiu), nil
}

func (op *OpenIDProvider) IsSameUser(_ request.CTX, dbUser, oauthUser *model.User) bool {
	return dbUser.AuthData != nil && oauthUser.AuthData != nil && *dbUser.AuthData == *oauthUser.AuthData
}

func parseJWTClaims(tokenString string) (*OpenIDClaims, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid JWT format: expected 3 parts")
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, errors.New("failed to decode JWT payload")
		}
	}

	var claims OpenIDClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, errors.New("failed to parse JWT claims")
	}

	return &claims, nil
}
