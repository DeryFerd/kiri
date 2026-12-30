package kiri

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestContainersActUsesDoField(t *testing.T) {
	input := `{"call":"c1","result":{}}` + "\n"
	var out bytes.Buffer
	h := NewHost(strings.NewReader(input), &out)
	if _, err := h.ContainersAct("c1", "restart"); err != nil {
		t.Fatalf("ContainersAct failed: %v", err)
	}
	line := strings.TrimSpace(out.String())
	var frame map[string]any
	if err := json.Unmarshal([]byte(line), &frame); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	args := frame["args"].(map[string]any)
	if args["id"] != "c1" || args["do"] != "restart" {
		t.Fatalf("expected {\"id\":\"c1\",\"do\":\"restart\"}, got %v", args)
	}
	if _, ok := args["action"]; ok {
		t.Fatalf("unexpected action field: %v", args)
	}
}

func TestRunCheckAndHostCall(t *testing.T) {
	input := strings.Join([]string{
		`{"job":"j1","kind":"hello"}`,
		`{"job":"j2","kind":"check","hook":"before-pull","ref":"nginx:latest"}`,
		`{"call":"c1","result":2}`,
		`{"call":"c2","result":true}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	err := RunIO(strings.NewReader(input), &out, func(job Job, host *Host) (any, error) {
		if job.Kind == "check" && strings.HasSuffix(job.TargetRef, ":latest") {
			prev, err := host.StoreGet("blocked")
			if err != nil {
				return nil, err
			}
			_ = host.StoreSet("blocked", int(prev.(float64))+1)
			return Block("pin a tag"), nil
		}
		return Allow(), nil
	})
	if err != nil {
		t.Fatalf("RunIO failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 frames, got %d: %s", len(lines), out.String())
	}
	var last map[string]any
	if err := json.Unmarshal([]byte(lines[3]), &last); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	res := last["result"].(map[string]any)
	if res["answer"] != "block" {
		t.Fatalf("expected block, got %v", res)
	}
}
