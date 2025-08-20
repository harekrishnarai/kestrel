package compliance

import "time"

// Framework represents a compliance framework definition
type Framework struct {
	Name         string          `yaml:"name" json:"name"`
	Version      string          `yaml:"version" json:"version"`
	Description  string          `yaml:"description" json:"description"`
	URL          string          `yaml:"url,omitempty" json:"url,omitempty"`
	Algorithms   []AlgorithmRule `yaml:"algorithms" json:"algorithms"`
	LastUpdated  time.Time       `yaml:"last_updated,omitempty" json:"last_updated,omitempty"`
}

// AlgorithmRule defines a rule for a specific algorithm
type AlgorithmRule struct {
	Name         string   `yaml:"name" json:"name"`
	Type         string   `yaml:"type" json:"type"` // hash, cipher, signature, kdf, etc.
	Status       string   `yaml:"status" json:"status"` // allowed, deprecated, forbidden, restricted
	Severity     string   `yaml:"severity,omitempty" json:"severity,omitempty"` // critical, high, medium, low, info
	Remediation  string   `yaml:"remediation,omitempty" json:"remediation,omitempty"`
	References   []string `yaml:"references,omitempty" json:"references,omitempty"`
	Description  string   `yaml:"description,omitempty" json:"description,omitempty"`
	
	// Additional constraints
	KeySizes     []int    `yaml:"key_sizes,omitempty" json:"key_sizes,omitempty"`
	Modes        []string `yaml:"modes,omitempty" json:"modes,omitempty"`
	MinKeySize   int      `yaml:"min_key_size,omitempty" json:"min_key_size,omitempty"`
	MaxKeySize   int      `yaml:"max_key_size,omitempty" json:"max_key_size,omitempty"`
}
