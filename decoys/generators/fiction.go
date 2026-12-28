package generators

import (
	"fmt"
	"math/rand/v2"
	"strings"

	"dsf.local/dsf/core/security"
)

// Company is a fictional organisation.
type Company struct {
	Name   string `json:"name"`
	Slug   string `json:"slug"`
	Domain string `json:"domain"`
}

// User is a fictional account.
type User struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Role  string `json:"role"`
	// PasswordHash is not the hash of anything.
	PasswordHash string `json:"password_hash"`
}

var (
	companyFirst  = []string{"Amber", "Basalt", "Cedar", "Delta", "Ember", "Fjord", "Granite", "Harbor", "Indigo", "Juniper"}
	companySecond = []string{"Analytics", "Freight", "Labs", "Logistics", "Systems", "Works"}
	firstNames    = []string{"Alex", "Dana", "Farah", "Ines", "Jon", "Kai", "Lina", "Mats", "Noor", "Omar", "Priya", "Sami", "Tova", "Yusuf"}
	lastNames     = []string{"Almond", "Brook", "Cairn", "Dune", "Elm", "Flint", "Grove", "Heath", "Isle", "Lark", "Moss", "Reed"}
	roles         = []string{"viewer", "editor", "support", "billing", "operator"}
)

func pick(list []string) string {
	// Fiction needs variety, not unpredictability.
	return list[rand.IntN(len(list))]
}

// NewCompany invents an organisation.
func NewCompany() Company {
	first, second := pick(companyFirst), pick(companySecond)
	slug := strings.ToLower(first + "-" + second)
	return Company{Name: first + " " + second, Slug: slug, Domain: slug + ".example.invalid"}
}

// NewUsers invents count accounts of company.
func NewUsers(company Company, count int) []User {
	users := make([]User, count)
	for i := range users {
		first, last := pick(firstNames), pick(lastNames)
		users[i] = User{
			ID:           i + 1,
			Name:         first + " " + last,
			Email:        fmt.Sprintf("%s.%s%d@%s", strings.ToLower(first), strings.ToLower(last), i+1, company.Domain),
			Role:         pick(roles),
			PasswordHash: security.NewID("DSF-NOT-A-HASH-"),
		}
	}
	return users
}
