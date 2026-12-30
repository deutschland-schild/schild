package cluster

import "encoding/json"

// ValuesInCluster says what the cluster agreed on, also for a module that this build lacks.
type ValuesInCluster interface {
	// ValueInCluster is the JSON object that holds for key (SharedValue.Key) in the whole
	// cluster, nil when there is none. It is made to be asked with every request.
	ValueInCluster(key string) (json.RawMessage, error)
}

// NoValuesInCluster is a gateway alone: nothing holds but what it has itself.
var NoValuesInCluster ValuesInCluster = alone{}

func (alone) ValueInCluster(string) (json.RawMessage, error) { return nil, nil }
