package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// readSecret reads TOTP_SECRET from a local .env file.
func readSecret(filename string) (string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return "", fmt.Errorf("cannot open %s; copy .env.example to .env and add TOTP_SECRET", filename)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if found && strings.TrimSpace(key) == "TOTP_SECRET" {
			value = strings.TrimSpace(value)
			if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
				value = value[1 : len(value)-1]
			}
			if strings.TrimSpace(value) != "" {
				return value, nil
			}
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("could not read %s", filename)
	}
	return "", fmt.Errorf("TOTP_SECRET is missing or empty in %s", filename)
}
