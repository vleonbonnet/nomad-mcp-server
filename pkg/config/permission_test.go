// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func validBase() *Config {
	return &Config{MCPCORSMode: "strict", TransportMode: "stdio", LogLevel: "info", Enterprise: "auto",
		MaxLogBytes: 1, RateLimitGlobal: "1:1", RateLimitSession: "1:1"}
}

func TestPermissionCheckSettings(t *testing.T) {
	c := validBase()
	require.NoError(t, c.Validate(), "off by default")

	c.PermissionAddr = "127.0.0.1:8090"
	require.ErrorContains(t, c.Validate(), EnvPermissionTokenFile)

	c.PermissionTokenFile = "/run/secrets/permission"
	require.NoError(t, c.Validate())

	for _, set := range []func(*Config){
		func(c *Config) { c.AllowVariableReads = true },
		func(c *Config) { c.AllowTokenSecrets = true },
		func(c *Config) { c.EnableACL = true },
	} {
		bad := *c
		set(&bad)
		require.Error(t, bad.Validate(), "secrets and ACL tools must stay off with the check on")
	}

	tokenOnly := validBase()
	tokenOnly.PermissionTokenFile = "/x"
	require.Error(t, tokenOnly.Validate())
}

func TestValidateLoopbackAddr(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8090", "127.0.0.2:1", "[::1]:8090", "127.0.0.1:0"} {
		require.NoError(t, ValidateLoopbackAddr(ok), ok)
	}
	for _, bad := range []string{"0.0.0.0:8090", "localhost:8090", "[::]:8090", "10.0.0.1:8090",
		"127.0.0.1", "127.0.0.1:http", "127.0.0.1:70000", ":8090", "example.com:80"} {
		require.Error(t, ValidateLoopbackAddr(bad), bad)
	}
}
