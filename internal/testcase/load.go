package testcase

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/miekg/dns"
	"gopkg.in/yaml.v3"
)

type Severity string

const (
	SeverityMust   Severity = "MUST"
	SeverityShould Severity = "SHOULD"
)

type Case struct {
	ID       string    `yaml:"id"`
	RFC      string    `yaml:"rfc"`
	Title    string    `yaml:"title"`
	Category string    `yaml:"category"`
	Severity        Severity           `yaml:"severity"`
	Query           QueryDef           `yaml:"query"`
	Expect          ExpectDef          `yaml:"expect"`
	TransferExpect  *TransferExpectDef `yaml:"transfer_expect"`
	Requires        []string           `yaml:"requires"`
	Notes           string             `yaml:"notes"`
	MetadataOnly    bool               `yaml:"-"`
}

type QueryDef struct {
	Builder     string   `yaml:"builder"` // "normal", "raw", "axfr", "ixfr", "notify"
	QName       string   `yaml:"qname"`
	QType       string   `yaml:"qtype"`
	EDNS        *EDNSDef `yaml:"edns"`
	Hex         string   `yaml:"hex"`          // for raw builder
	HexTemplate string   `yaml:"hex_template"` // for raw builder template file
	IXFRSerial  string   `yaml:"ixfr_serial"`  // for ixfr builder (template evaluated)
	Tsig        *TsigDef `yaml:"tsig"`
}

type TsigDef struct {
	KeyName       string `yaml:"key_name"`
	Algorithm     string `yaml:"algorithm"`
	Secret        string `yaml:"secret"`
	FudgeOverride *int64 `yaml:"fudge_override"`
}

type EDNSDef struct {
	Enabled bool   `yaml:"enabled"`
	UDPSize uint16 `yaml:"udp_size"`
	DNSSEC  bool   `yaml:"dnssec"`
}

type AnswerContainsDef struct {
	Type           string  `yaml:"type"`
	Name           string  `yaml:"name"`
	RData          string  `yaml:"rdata"`
	TypeCovered    string  `yaml:"type_covered"`
	DnskeyProtocol *uint8  `yaml:"dnskey_protocol"`
}

type NSEC3ConstraintsDef struct {
	MaxIterations *uint16 `yaml:"max_iterations"`
	MaxSaltLength *uint8  `yaml:"max_salt_length"`
	HashAlgorithm *uint8  `yaml:"hash_algorithm"`
}

type ExpectDef struct {
	RCode            string                `yaml:"rcode"`
	Flags            map[string]*bool      `yaml:"flags"`
	EDNSPresent      *bool                 `yaml:"edns_present"`
	AnswerContains   []AnswerContainsDef   `yaml:"answer_contains"`
	AuthorityContains []AnswerContainsDef  `yaml:"authority_contains"`
	AnyOf            []ExpectDef           `yaml:"any_of"`
	NoneOf           []ExpectDef           `yaml:"none_of"`
	TsigVerified     *bool                 `yaml:"tsig_verified"`
	NSEC3Constraints *NSEC3ConstraintsDef  `yaml:"nsec3_constraints"`
}

type TransferExpectDef struct {
	StartsWithSOA     *bool `yaml:"starts_with_soa"`
	EndsWithSOA       *bool `yaml:"ends_with_soa"`
	SOASerialMatches  *bool `yaml:"soa_serial_matches"`
	MinMessageCount   *int  `yaml:"min_message_count"`
	MessageCountExact *int  `yaml:"message_count_exact"`
	RecordCountExact  *int  `yaml:"record_count_exact"`
}

type LoadError struct {
	File  string
	Error error
}

type LoadResult struct {
	Cases  []Case
	Errors []LoadError
}

// LoadDir reads YAML files from a specified directory recursively.
// It returns an error *only* if the directory traversal itself fails completely (e.g. dir doesn't exist).
// Errors encountered while parsing individual YAML files or templates are returned in LoadResult.Errors.
func LoadDir(dir string, wireTemplatesDir string, vars map[string]string, capMap map[string]bool) (*LoadResult, error) {
	result := &LoadResult{}

	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(info.Name(), ".yaml") && !strings.HasSuffix(info.Name(), ".yml") {
			return nil
		}

		b, err := os.ReadFile(path)
		if err != nil {
			result.Errors = append(result.Errors, LoadError{File: path, Error: fmt.Errorf("read file: %w", err)})
			return nil
		}

		type CaseMetadata struct {
			ID       string   `yaml:"id"`
			RFC      string   `yaml:"rfc"`
			Title    string   `yaml:"title"`
			Category string   `yaml:"category"`
			Severity Severity `yaml:"severity"`
			Requires []string `yaml:"requires"`
		}

		var meta CaseMetadata
		if err := yaml.Unmarshal(b, &meta); err != nil {
			// Ignore unmarshal errors here, they will be caught by the full unmarshal later
		} else {
			skip := false
			for _, req := range meta.Requires {
				if !capMap[req] {
					skip = true
					break
				}
			}
			if skip {
				c := Case{
					ID:           meta.ID,
					RFC:          meta.RFC,
					Title:        meta.Title,
					Category:     meta.Category,
					Severity:     meta.Severity,
					Requires:     meta.Requires,
					MetadataOnly: true,
				}
				result.Cases = append(result.Cases, c)
				return nil
			}
		}

		// Parse as template first.
		// "missingkey=error" ensures that an undefined variable causes an error instead of being silently ignored.
		tmpl, err := template.New(info.Name()).Option("missingkey=error").Funcs(template.FuncMap{
			"dnsNameToHex": DnsNameToHex,
		}).Parse(string(b))
		if err != nil {
			result.Errors = append(result.Errors, LoadError{File: path, Error: fmt.Errorf("template parse: %w", err)})
			return nil
		}

		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, vars); err != nil {
			result.Errors = append(result.Errors, LoadError{File: path, Error: fmt.Errorf("template execute: %w", err)})
			return nil
		}

		var c Case
		if err := yaml.Unmarshal(buf.Bytes(), &c); err != nil {
			result.Errors = append(result.Errors, LoadError{File: path, Error: fmt.Errorf("yaml unmarshal: %w", err)})
			return nil
		}

		// Validation: hex and hex_template exclusivity
		if c.Query.Hex != "" && c.Query.HexTemplate != "" {
			result.Errors = append(result.Errors, LoadError{File: path, Error: fmt.Errorf("query.hex and query.hex_template cannot be used together")})
			return nil
		}

		// Validation: any_of / none_of exclusivity
		if len(c.Expect.AnyOf) > 0 && len(c.Expect.NoneOf) > 0 {
			result.Errors = append(result.Errors, LoadError{File: path, Error: fmt.Errorf("any_of and none_of cannot be used together")})
			return nil
		}
		
		isAnyOrNone := len(c.Expect.AnyOf) > 0 || len(c.Expect.NoneOf) > 0
		hasPlainExpect := c.Expect.RCode != "" || len(c.Expect.Flags) > 0 || c.Expect.EDNSPresent != nil || len(c.Expect.AnswerContains) > 0 || len(c.Expect.AuthorityContains) > 0 || c.Expect.TsigVerified != nil || c.Expect.NSEC3Constraints != nil
		
		if isAnyOrNone && hasPlainExpect {
			result.Errors = append(result.Errors, LoadError{File: path, Error: fmt.Errorf("any_of/none_of cannot be mixed with plain expectations (rcode, flags, tsig_verified, etc) in the same block")})
			return nil
		}

		// Load HexTemplate if present
		if c.Query.HexTemplate != "" {
			tmplPath := filepath.Join(wireTemplatesDir, c.Query.HexTemplate)
			tmplBytes, err := os.ReadFile(tmplPath)
			if err != nil {
				result.Errors = append(result.Errors, LoadError{File: path, Error: fmt.Errorf("read hex_template %s: %w", tmplPath, err)})
				return nil
			}

			hexTmpl, err := template.New(c.Query.HexTemplate).Option("missingkey=error").Funcs(template.FuncMap{
				"dnsNameToHex": DnsNameToHex,
			}).Parse(string(tmplBytes))
			if err != nil {
				result.Errors = append(result.Errors, LoadError{File: path, Error: fmt.Errorf("parse hex_template: %w", err)})
				return nil
			}

			var hexBuf bytes.Buffer
			if err := hexTmpl.Execute(&hexBuf, vars); err != nil {
				result.Errors = append(result.Errors, LoadError{File: path, Error: fmt.Errorf("execute hex_template: %w", err)})
				return nil
			}
			c.Query.Hex = hexBuf.String()
		}

		// Validate answer_contains types recursively
		validateTypes := func(exp ExpectDef) error {
			for _, ac := range exp.AnswerContains {
				if ac.Type != "" {
					if _, ok := dns.StringToType[strings.ToUpper(ac.Type)]; !ok {
						return fmt.Errorf("invalid type in answer_contains: %s", ac.Type)
					}
				}
			}
			for _, ac := range exp.AuthorityContains {
				if ac.Type != "" {
					if _, ok := dns.StringToType[strings.ToUpper(ac.Type)]; !ok {
						return fmt.Errorf("invalid type in authority_contains: %s", ac.Type)
					}
				}
			}
			return nil
		}

		if err := validateTypes(c.Expect); err != nil {
			result.Errors = append(result.Errors, LoadError{File: path, Error: err})
			return nil
		}
		for _, anyExp := range c.Expect.AnyOf {
			if err := validateTypes(anyExp); err != nil {
				result.Errors = append(result.Errors, LoadError{File: path, Error: err})
				return nil
			}
		}
		for _, noneExp := range c.Expect.NoneOf {
			if err := validateTypes(noneExp); err != nil {
				result.Errors = append(result.Errors, LoadError{File: path, Error: err})
				return nil
			}
		}

		result.Cases = append(result.Cases, c)
		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to walk directory %s: %w", dir, err)
	}

	return result, nil
}

// DnsNameToHex converts a domain name string to its hex wire format representation.
func DnsNameToHex(s string) (string, error) {
	if s == "" {
		return "00", nil
	}
	s = dns.Fqdn(s)
	b := make([]byte, 255)
	off, err := dns.PackDomainName(s, b, 0, nil, false)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", b[:off]), nil
}
