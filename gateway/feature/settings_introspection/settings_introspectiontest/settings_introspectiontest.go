// Package settings_introspectiontest is what the tests of others need of the settings
// introspection (CODING_GUIDELINES.md, section 8). TEST ONLY.
package settings_introspectiontest

import "github.com/deutschland-schild/schild/gateway/feature/settings_introspection/internal"

// IntrospectedGateways is the answer of getSettingsIntrospection.
type IntrospectedGateways = internal.IntrospectedGateways
