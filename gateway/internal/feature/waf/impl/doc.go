// Package impl is the module schild.waf (FEAT-02): it inspects every request with
// the OWASP CRS, the rules of the operator and those of the CrowdSec Hub.
//
//	engine    compiles the rules with Coraza and analyses the matches
//	registry  the repositories crs, crowdsec and local with their states
//
// What the gateway knows of it is package waf above and modules.WAF. How a
// request is held against the limits, the slots and the time of an evaluation
// is the business of the gate.
package impl
