package api

import (
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"dsf.local/dsf/central/auth"
	"dsf.local/dsf/central/store"
	"dsf.local/dsf/core/correlation"
)

func (a *API) health(w http.ResponseWriter, r *http.Request) error {
	if err := a.store.Ping(r.Context()); err != nil {
		return &apiError{status: 503, code: "unavailable", message: "database unreachable"}
	}
	return ok(w, map[string]string{"status": "ok"})
}

func (a *API) cookie(value string, maxAge int) *http.Cookie {
	// Browsers accept Secure cookies over plain HTTP on localhost, so this
	// needs no exception for local use.
	return &http.Cookie{Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}

func (a *API) login(w http.ResponseWriter, r *http.Request) error {
	if !sameOrigin(r) {
		return errCSRF
	}
	var in struct{ Email, Password string }
	if err := decode(r, &in); err != nil {
		return err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if len(email) > 254 {
		return invalid("invalid email")
	}
	if allowed, retry := a.loginByAccount.Allow(email); !allowed {
		return tooMany(retry)
	}
	select {
	case a.hashing <- struct{}{}:
		defer func() { <-a.hashing }()
	case <-r.Context().Done():
		return tooMany(time.Second)
	}
	user, err := a.store.UserByEmail(r.Context(), email)
	if errors.Is(err, store.ErrNotFound) {
		auth.CheckPassword(a.dummyHash, in.Password)
		return &apiError{status: 401, code: "bad_credentials", message: "wrong email or password"}
	} else if err != nil {
		return err
	}
	if !auth.CheckPassword(user.PasswordHash, in.Password) {
		a.audit(r, user, "", "login.failed", "")
		return &apiError{status: 401, code: "bad_credentials", message: "wrong email or password"}
	}
	token, hash := auth.NewToken(auth.SessionPrefix)
	if err := a.store.CreateSession(r.Context(), hash, user.ID, a.options.SessionTTL); err != nil {
		return err
	}
	a.audit(r, user, "", "login", "")
	http.SetCookie(w, a.cookie(token, int(a.options.SessionTTL.Seconds())))
	return ok(w, user)
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) error {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return errUnauthorised
	}
	if err := a.store.DeleteSession(r.Context(), auth.HashToken(cookie.Value)); err != nil {
		return err
	}
	a.audit(r, userFrom(r), "", "logout", "")
	http.SetCookie(w, a.cookie("", -1))
	return ok(w, struct{}{})
}

// changePassword replaces the caller's password and ends their other sessions.
func (a *API) changePassword(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	user := userFrom(r)
	// Guessing the current password from a stolen session is limited too.
	if allowed, retry := a.loginByAccount.Allow(strings.ToLower(user.Email)); !allowed {
		return tooMany(retry)
	}
	if !auth.CheckPassword(user.PasswordHash, in.Current) {
		return &apiError{status: 403, code: "bad_credentials", message: "the current password is wrong"}
	}
	hash, err := auth.HashPassword(in.New, a.options.Iterations)
	if errors.Is(err, auth.ErrWeakPassword) {
		return invalid(err.Error())
	} else if err != nil {
		return err
	}
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return errUnauthorised
	}
	if err := a.store.SetPassword(r.Context(), user.ID, hash, auth.HashToken(cookie.Value)); err != nil {
		return err
	}
	a.audit(r, user, "", "password.change", user.ID)
	return ok(w, struct{}{})
}

func (a *API) me(w http.ResponseWriter, r *http.Request) error {
	return ok(w, userFrom(r))
}

func (a *API) listUsers(w http.ResponseWriter, r *http.Request) error {
	users, err := a.store.Users(r.Context(), userFrom(r).OrganizationID)
	if err != nil {
		return err
	}
	return ok(w, map[string]any{"items": users})
}

func (a *API) createUser(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Email    string     `json:"email"`
		Password string     `json:"password"`
		Role     store.Role `json:"role"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	address, err := mail.ParseAddress(in.Email)
	if err != nil || address.Address != in.Email || len(in.Email) > 254 {
		return invalid("invalid email")
	}
	if !in.Role.Valid() || in.Role == store.RoleOwner {
		return invalid("role must be admin, analyst or viewer")
	}
	hash, err := auth.HashPassword(in.Password, a.options.Iterations)
	if errors.Is(err, auth.ErrWeakPassword) {
		return invalid(err.Error())
	} else if err != nil {
		return err
	}
	actor := userFrom(r)
	user, err := a.store.CreateUser(r.Context(), actor.OrganizationID, strings.ToLower(in.Email), hash, in.Role)
	if err != nil {
		return err
	}
	a.audit(r, actor, "", "user.create", user.ID)
	write(w, http.StatusCreated, user)
	return nil
}

func (a *API) disableUser(w http.ResponseWriter, r *http.Request) error {
	userID, err := id(r)
	if err != nil {
		return err
	}
	actor := userFrom(r)
	if err := a.store.DisableUser(r.Context(), actor.OrganizationID, userID); err != nil {
		return err
	}
	a.audit(r, actor, "", "user.disable", userID)
	return ok(w, struct{}{})
}

func (a *API) auditLog(w http.ResponseWriter, r *http.Request) error {
	limit, err := pageSize(r)
	if err != nil {
		return err
	}
	after, err := query(r, "cursor")
	if err != nil {
		return err
	}
	entries, err := a.store.AuditLog(r.Context(), userFrom(r).OrganizationID, after, limit)
	if err != nil {
		return err
	}
	return ok(w, entries)
}

func (a *API) system(w http.ResponseWriter, _ *http.Request) error {
	return ok(w, map[string]any{
		"version": a.options.Version, "event_schema_version": "1.0",
		"session_hours": a.options.SessionTTL.Hours(), "default_policy": correlation.Default(),
	})
}
