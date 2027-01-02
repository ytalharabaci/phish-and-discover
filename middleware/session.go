package middleware

import (
	"encoding/gob"
	"net/http"

	"github.com/gorilla/securecookie"
	"github.com/gorilla/sessions"
	"github.com/ytalharabaci/phish-and-discover/models"
)

// init registers the necessary models to be saved in the session later
func init() {
	gob.Register(&models.User{})
	gob.Register(&models.Flash{})
	Store.Options.HttpOnly = true
	// gorilla/sessions defaults the session cookie to SameSite=None, which
	// modern browsers (and tracking-protection features like Firefox ETP)
	// drop or partition on the post-login redirect behind a reverse proxy —
	// the admin login then loops back to /login forever. This is a first-party
	// admin cookie, so Lax is both correct and reliably sent on the top-level
	// navigation after login. Secure stays true (the panel is always HTTPS).
	Store.Options.SameSite = http.SameSiteLaxMode
	// This sets the maxAge to 5 days for all cookies
	Store.MaxAge(86400 * 5)
}

// Store contains the session information for the request
var Store = sessions.NewCookieStore(
	[]byte(securecookie.GenerateRandomKey(64)), //Signing key
	[]byte(securecookie.GenerateRandomKey(32)))
