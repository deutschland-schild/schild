package behaviour

import (
	"net/http/httptest"
	"testing"

	"github.com/deutschland-schild/schild/gateway/internal/feature/hot_path"
)

// The hot path calls the WatchedRequest without a look whether there is one.
func TestNoBehaviourHasNothingToSay(t *testing.T) {
	r := httptest.NewRequest("POST", "https://shop.example/login?a=1", nil)
	watched, before := NoBehaviour.Answer(r, hot_path.RequestFacts{Website: "shop.example"})
	if watched == nil {
		t.Fatal("no WatchedRequest")
	}
	for moment, result := range map[string]hot_path.StageResult{"before the inspection": before, "after it": watched.AnswerInspected(r, hot_path.InspectedRequest{})} {
		if result.Outcome != hot_path.GoesOn || result.Write != nil || result.Sources != nil {
			t.Errorf("%s: %+v, want nothing", moment, result)
		}
	}
	watched.Finished(hot_path.FinishedRequest{})
}
