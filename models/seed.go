package models

import (
	"time"

	log "github.com/ytalharabaci/phish-and-discover/logger"
	"github.com/ytalharabaci/phish-and-discover/seedtemplates"
)

// SeedDefaultTemplates creates the bundled example email templates for the
// given user. It is idempotent: any template whose name already exists for the
// user is left untouched, so it is safe to run on every startup. (A consequence
// is that deleting a bundled template will re-create it on the next restart.)
func SeedDefaultTemplates(uid int64) error {
	seeds, err := seedtemplates.Load()
	if err != nil {
		return err
	}
	created := 0
	for _, s := range seeds {
		// Skip if a template with this name already exists for the user.
		if existing, _ := GetTemplateByName(s.Name, uid); existing.Id != 0 {
			continue
		}
		t := Template{
			UserId:       uid,
			Name:         s.Name,
			Subject:      s.Subject,
			HTML:         s.HTML,
			ModifiedDate: time.Now().UTC(),
			Attachments:  []Attachment{},
		}
		if err := PostTemplate(&t); err != nil {
			log.Errorf("seed template %q failed: %v", s.Name, err)
			continue
		}
		created++
	}
	if created > 0 {
		log.Infof("Seeded %d example email template(s) for user %d", created, uid)
	}
	return nil
}
