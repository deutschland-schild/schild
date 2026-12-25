package geo

// CalledFromHotPath is Geo: the hot path asks for the client of every request what the APIs ask
// for an address they show. NoGeo stands for it in a build without the module.
type CalledFromHotPath = Geo
