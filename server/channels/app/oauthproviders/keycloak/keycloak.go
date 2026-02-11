// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

package oauthkeycloak

import (
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/shared/mlog"
	"github.com/mattermost/mattermost/server/public/shared/request"
	"github.com/mattermost/mattermost/server/v8/einterfaces"
)

type KeycloakProvider struct {
}

type KeycloakUser struct {
	Id       int64  `json:"id"`
	Username string `json:"username"`
	Login    string `json:"login"`
	Email    string `json:"email"`
	Name     string `json:"name"`
}

func init() {
	provider := &KeycloakProvider{}
	einterfaces.RegisterOAuthProvider(model.UserAuthServiceKeycloak, provider)
}

func userFromKeycloakUser(logger mlog.LoggerIFace, klu *KeycloakUser) *model.User {
	user := &model.User{}
	username := klu.Username
	if username == "" {
		username = klu.Login
	}
	user.Username = model.CleanUsername(logger, username)
	splitName := strings.Split(klu.Name, " ")
	if len(splitName) == 2 {
		user.FirstName = splitName[0]
		user.LastName = splitName[1]
	} else if len(splitName) >= 2 {
		user.FirstName = splitName[0]
		user.LastName = strings.Join(splitName[1:], " ")
	} else {
		user.FirstName = klu.Name
	}
	user.Email = klu.Email
	user.Email = strings.ToLower(user.Email)
	userId := klu.getAuthData()
	user.AuthData = &userId
	user.AuthService = model.UserAuthServiceKeycloak

	return user
}

func keycloakUserFromJSON(data io.Reader) (*KeycloakUser, error) {
	decoder := json.NewDecoder(data)
	var klu KeycloakUser
	err := decoder.Decode(&klu)
	if err != nil {
		return nil, err
	}
	return &klu, nil
}

func (klu *KeycloakUser) IsValid() error {
	if klu.Id == 0 {
		return errors.New("user id can't be 0")
	}

	if klu.Email == "" {
		return errors.New("user e-mail should not be empty")
	}

	return nil
}

func (klu *KeycloakUser) getAuthData() string {
	return strconv.FormatInt(klu.Id, 10)
}

func (kp *KeycloakProvider) GetUserFromJSON(rctx request.CTX, data io.Reader, tokenUser *model.User) (*model.User, error) {
	klu, err := keycloakUserFromJSON(data)
	if err != nil {
		return nil, err
	}
	if err = klu.IsValid(); err != nil {
		return nil, err
	}

	return userFromKeycloakUser(rctx.Logger(), klu), nil
}

func (kp *KeycloakProvider) GetSSOSettings(_ request.CTX, config *model.Config, service string) (*model.SSOSettings, error) {
	return &config.KeycloakSettings, nil
}

func (kp *KeycloakProvider) GetUserFromIdToken(_ request.CTX, idToken string) (*model.User, error) {
	return nil, nil
}

func (kp *KeycloakProvider) IsSameUser(_ request.CTX, dbUser, oauthUser *model.User) bool {
	return dbUser.AuthData == oauthUser.AuthData
}
