package ispcontrol

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPolicyAndRouterDispatch(t *testing.T) {
	router := NewRouter(DefaultPolicy(), NewSimulatorAdapter(ResourceNAS, OperationInspect, OperationPlan))
	valid := OperationRequest{TenantID: "tenant-a", ResourceKind: ResourceNAS, Operation: OperationInspect, ResourceID: "nas-1", CorrelationID: "corr-1", OperationID: "op-1"}
	got, operationError := router.Execute(context.Background(), valid)
	if operationError != nil || got.Status != "planned" || !got.Simulated || got.TenantID != valid.TenantID {
		t.Fatalf("valid operation result=%+v error=%v", got, operationError)
	}
	if err := router.policy.Validate(OperationRequest{}); err == nil || err.Code != ErrorInvalidRequest {
		t.Fatalf("empty request should fail validation: %v", err)
	}
	unsupported := valid
	unsupported.ResourceKind = "olt"
	if _, err := router.Execute(context.Background(), unsupported); err == nil || err.Code != ErrorUnsupportedKind {
		t.Fatalf("unsupported kind should fail closed: %v", err)
	}
	unregistered := valid
	unregistered.ResourceKind = ResourceSubscriber
	if _, err := router.Execute(context.Background(), unregistered); err == nil || err.Code != ErrorAdapterUnavailable {
		t.Fatalf("unregistered adapter should fail closed: %v", err)
	}
}

func TestSimulatorAdapterDoesNotAcceptMissingResourceID(t *testing.T) {
	adapter := NewSimulatorAdapter(ResourceNAS, OperationInspect)
	_, err := adapter.Plan(context.Background(), OperationRequest{TenantID: "tenant-a", ResourceKind: ResourceNAS, Operation: OperationInspect})
	if err == nil {
		t.Fatal("expected missing resource id failure")
	}
}

func TestIspHealthAndReadinessHandlers(t *testing.T) {
	router := NewRouter(DefaultPolicy(), NewSimulatorAdapter(ResourceNAS, OperationInspect, OperationPlan))
	handler := NewHandler(router, 5*time.Second)
	health := httptest.NewRecorder()
	handler.HandleHealth(health, httptest.NewRequest(http.MethodGet, "/isp/health", nil))
	var healthBody map[string]string
	if err := json.NewDecoder(health.Body).Decode(&healthBody); err != nil || health.Code != http.StatusOK || healthBody["status"] != "ok" {
		t.Fatalf("health status=%d response=%v error=%v", health.Code, healthBody, err)
	}
	ready := httptest.NewRecorder()
	handler.HandleReadiness(ready, httptest.NewRequest(http.MethodGet, "/isp/readiness", nil))
	var report ReadinessReport
	if err := json.NewDecoder(ready.Body).Decode(&report); err != nil || ready.Code != http.StatusOK || report.AdapterCount != 1 || !report.Signals["readiness"] {
		t.Fatalf("readiness status=%d report=%+v error=%v", ready.Code, report, err)
	}
	empty := NewHandler(NewRouter(DefaultPolicy()), time.Second)
	notReady := httptest.NewRecorder()
	empty.HandleReadiness(notReady, httptest.NewRequest(http.MethodGet, "/isp/readiness", nil))
	if notReady.Code != http.StatusServiceUnavailable {
		t.Fatalf("empty router readiness status=%d", notReady.Code)
	}
}

func TestIspReloadHandler(t *testing.T) {
	handler := NewHandler(NewRouter(DefaultPolicy()), time.Second)
	recorder := httptest.NewRecorder()
	handler.HandleReload(recorder, httptest.NewRequest(http.MethodPost, "/isp/admin/reload", nil))
	var response map[string]string
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil || recorder.Code != http.StatusOK || response["status"] != "reloaded" {
		t.Fatalf("reload status=%d response=%v error=%v", recorder.Code, response, err)
	}
}
