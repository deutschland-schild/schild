package caddymodule

import "github.com/deutschland-schild/schild/gateway/internal/feature/storage/store"

// References are the configs that hold the counting of the gateway with st.
func References(st *store.Store) int {
	return monitoringStates.References(st)
}
