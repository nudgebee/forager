package kafka

import (
	"context"
	"log/slog"
	"os"
	"slices"
	"testing"

	"github.com/IBM/sarama"

	"nudgebee/forager/pkg/proxy"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
}

func TestProxy_Type(t *testing.T) {
	p := New(testLogger())
	if p.Type() != "kafka-proxy" {
		t.Errorf("expected kafka-proxy, got %s", p.Type())
	}
}

func TestProxy_NotConfigured(t *testing.T) {
	p := New(testLogger())
	_, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{Action: "kafka_topics"})
	if err == nil || err.Error() != "kafka not configured" {
		t.Errorf("expected 'kafka not configured', got %v", err)
	}
}

func TestProxy_HealthCheck_NotConfigured(t *testing.T) {
	p := New(testLogger())
	err := p.HealthCheck(context.Background())
	if err == nil {
		t.Error("expected error for health check on unconfigured proxy")
	}
}

func TestProxy_Close_NoClient(t *testing.T) {
	p := New(testLogger())
	if err := p.Close(); err != nil {
		t.Errorf("Close on nil client should not error: %v", err)
	}
}

func TestProxy_Configure_MissingBrokers(t *testing.T) {
	p := New(testLogger())
	err := p.Configure(map[string]any{}, map[string]string{})
	if err == nil || err.Error() != "missing brokers configuration" {
		t.Errorf("expected missing brokers error, got %v", err)
	}
}

func TestProxy_UnknownAction(t *testing.T) {
	p := New(testLogger())
	_, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{Action: "kafka_unknown"})
	if err == nil || err.Error() != "kafka not configured" {
		t.Errorf("expected not configured error, got %v", err)
	}
}

// Asking about a topic that does not exist must not make the broker create it,
// which is what a broker with auto.create.topics.enable does when a metadata
// request allows it.
func TestProxy_TopicOffsets_DoesNotCreateTopic(t *testing.T) {
	broker := sarama.NewMockBroker(t, 1)
	defer broker.Close()
	broker.SetHandlerByMap(map[string]sarama.MockResponse{
		"ApiVersionsRequest": sarama.NewMockApiVersionsResponse(t).
			SetApiKeys([]sarama.ApiVersionsResponseKey{{ApiKey: 3, MinVersion: 1, MaxVersion: 9}}), // 3 is Metadata
		"MetadataRequest": sarama.NewMockMetadataResponse(t).
			SetController(broker.BrokerID()).SetBroker(broker.Addr(), broker.BrokerID()),
	})
	p := New(slog.New(slog.DiscardHandler))
	if err := p.Configure(map[string]any{"brokers": broker.Addr()}, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close() }()

	_, err := p.HandleRequest(context.Background(), &proxy.ActionRequest{
		Action: "kafka_topic_offsets", Params: map[string]any{"topic": "missing"},
	})
	if err == nil {
		t.Fatal("expected an error for a topic that does not exist")
	}
	asked := false
	for _, rr := range broker.History() {
		if m, ok := rr.Request.(*sarama.MetadataRequest); ok && slices.Contains(m.Topics, "missing") {
			asked = true
			if m.AllowAutoTopicCreation {
				t.Error("the metadata request lets the broker create the topic")
			}
		}
	}
	if !asked {
		t.Fatal("no metadata request named the topic")
	}
}
