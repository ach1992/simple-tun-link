package domain

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestCanonicalRoutedPrefixSet(t *testing.T) {
	a, err := NewIPv4PrefixSet([]string{"203.0.113.0/24", "0.0.0.0/0", "203.0.113.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewIPv4PrefixSet([]string{"0.0.0.0/0", "203.0.113.0/24"})
	if err != nil || a != b {
		t.Fatal("semantically equal prefix sets differ")
	}
	v := a.Values()
	v[0] = "changed"
	if !reflect.DeepEqual(a.Values(), []string{"0.0.0.0/0", "203.0.113.0/24"}) {
		t.Fatal("caller mutated canonical set")
	}
	raw, err := json.Marshal(a)
	var round IPv4PrefixSet
	if err != nil || json.Unmarshal(raw, &round) != nil || round != a {
		t.Fatal("prefix set lost in JSON")
	}
	for _, v := range []string{"null", "[null]", "[\"192.0.2.1/24\"]", "[\"2001:db8::/64\"]", "[\"not-a-prefix\"]"} {
		if json.Unmarshal([]byte(v), &round) == nil {
			t.Fatalf("invalid prefix policy accepted: %s", v)
		}
	}
}
