package config

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestREADMEConfigurationExamples(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}

	examples := readmeTOMLExamples(string(readme))
	if len(examples) != 2 {
		t.Fatalf("expected exactly two TOML examples in README's Configuration section, got %d", len(examples))
	}

	names := []string{"relay server", "submission server"}
	for i, example := range examples {
		t.Setenv("DELIVERY_AUTH_TOKEN", "test-delivery-token")
		t.Setenv("AUTH_TOKEN", "test-auth-token")
		t.Setenv("S3_ACCESS_KEY", "test-s3-access-key")
		t.Setenv("S3_SECRET_KEY", "test-s3-secret-key")

		path := filepath.Join(t.TempDir(), "readme-example.toml")
		if err := os.WriteFile(path, []byte(example), 0600); err != nil {
			t.Fatalf("write %s README example: %v", names[i], err)
		}

		cfg, stderr, err := loadFromFileCapturingStderr(path)
		if err != nil {
			t.Errorf("load %s README example: %v", names[i], err)
			continue
		}
		if strings.Contains(stderr, "unknown config key") {
			t.Errorf("%s README example emitted an unknown-config-key warning:\n%s", names[i], stderr)
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("validate %s README example: %v", names[i], err)
		}
	}
}

func readmeTOMLExamples(readme string) []string {
	const sectionHeading = "### 2. Configuration"
	start := strings.Index(readme, sectionHeading)
	if start < 0 {
		return nil
	}
	section := readme[start+len(sectionHeading):]
	if next := strings.Index(section, "\n### "); next >= 0 {
		section = section[:next]
	}

	var examples []string
	var current []string
	inTOML := false
	for _, line := range strings.Split(section, "\n") {
		if !inTOML {
			if strings.TrimSpace(line) == "```toml" {
				inTOML = true
				current = nil
			}
			continue
		}
		if strings.TrimSpace(line) == "```" {
			examples = append(examples, strings.Join(current, "\n"))
			inTOML = false
			continue
		}
		current = append(current, line)
	}
	return examples
}

func loadFromFileCapturingStderr(path string) (*Config, string, error) {
	stderrFile, err := os.CreateTemp("", "mizu-stderr-*.log")
	if err != nil {
		return nil, "", err
	}
	defer os.Remove(stderrFile.Name())
	defer stderrFile.Close()

	originalStderr := os.Stderr
	os.Stderr = stderrFile
	defer func() {
		os.Stderr = originalStderr
	}()

	cfg, loadErr := LoadFromFile(path)
	if _, err := stderrFile.Seek(0, io.SeekStart); err != nil {
		return cfg, "", err
	}
	stderr, err := io.ReadAll(stderrFile)
	if err != nil {
		return cfg, "", err
	}
	if err := stderrFile.Close(); err != nil {
		return cfg, string(stderr), err
	}
	return cfg, string(stderr), loadErr
}
