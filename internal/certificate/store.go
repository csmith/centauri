package certificate

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"chameth.com/x/file"
)

// JsonStore is responsible for storing and managing certificates. It can save and load data to/from a JSON file.
type JsonStore struct {
	path string

	// writeMu serialises changes to certificates and writes to disk. Readers don't take it: certificates is
	// replaced, never modified, so a loaded slice can be read while a change is being made.
	writeMu      sync.Mutex
	certificates atomic.Pointer[[]*Details]

	locksMu sync.Mutex
	locks   map[string]*sync.Mutex
}

// NewStore creates a new certificate store using the specified path for storage, and tries to load any saved data.
func NewStore(path string) (*JsonStore, error) {
	j := &JsonStore{
		path:  path,
		locks: make(map[string]*sync.Mutex),
	}

	if err := j.load(); err != nil {
		return nil, err
	}

	return j, nil
}

// GetCertificate returns a copy of a previously stored certificate for the given provider, subject and alt names,
// or `nil` if none exists. It never returns an error.
//
// Returned certificates are not guaranteed to be valid.
func (j *JsonStore) GetCertificate(provider string, subjectName string, altNames []string) (*Details, error) {
	for _, certificate := range *j.certificates.Load() {
		if certificate.IsFor(subjectName, altNames) && certificate.Provider == provider {
			c := *certificate
			return &c, nil
		}
	}
	return nil, nil
}

// LockCertificate acquires a lock over the writing of the given certificate. All calls to LockCertificate should
// be followed by calls to UnlockCertificate.
func (j *JsonStore) LockCertificate(subjectName string, altNames []string) {
	j.lockFor(subjectName, altNames).Lock()
}

// UnlockCertificate releases a previously acquired lock over the writing of the given certificate.
func (j *JsonStore) UnlockCertificate(subjectName string, altNames []string) {
	j.lockFor(subjectName, altNames).Unlock()
}

// SaveCertificate saves a copy of the certificate to disk, replacing any with the same provider and names, and
// removing any that are no longer valid. Callers should hold the certificate's lock from LockCertificate.
func (j *JsonStore) SaveCertificate(certificate *Details) error {
	j.writeMu.Lock()
	defer j.writeMu.Unlock()

	current := *j.certificates.Load()
	updated := make([]*Details, 0, len(current)+1)
	for _, existing := range current {
		replaced := existing.IsFor(certificate.Subject, certificate.AltNames) &&
			existing.Provider == certificate.Provider
		if !replaced && existing.ValidFor(0) {
			updated = append(updated, existing)
		}
	}
	c := *certificate
	updated = append(updated, &c)
	j.certificates.Store(&updated)

	b, err := json.Marshal(updated)
	if err != nil {
		return err
	}
	return file.Write(j.path, b, 0600)
}

// load attempts to load the current store from disk. If the file is not found, the store starts empty.
func (j *JsonStore) load() error {
	var certificates []*Details
	b, err := os.ReadFile(j.path)
	if err == nil {
		err = json.Unmarshal(b, &certificates)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}

	j.certificates.Store(&certificates)
	return err
}

// lockFor provides the mutex to use for locking access to the given certificate.
func (j *JsonStore) lockFor(subjectName string, altNames []string) *sync.Mutex {
	key := strings.Join(append([]string{subjectName}, altNames...), ";")

	j.locksMu.Lock()
	defer j.locksMu.Unlock()

	if mu, ok := j.locks[key]; ok {
		return mu
	}
	mu := &sync.Mutex{}
	j.locks[key] = mu
	return mu
}
