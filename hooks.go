package proxilite

import (
	"context"
	"time"
)

// ProbeFunc valida se um proxy vivo também está apto para o serviço alvo do chamador.
// Retorna alive=true se o proxy está aprovado, quotaExhausted=true se o transporte funciona
// mas a quota no serviço alvo esgotou (elegível para reciclagem como scraper), e err em caso de falha.
type ProbeFunc func(ctx context.Context, proxyURL string) (alive bool, quotaExhausted bool, err error)

// Store define o contrato de persistência opcional (ex: Redis/Godis) utilizado pelo Harvester.
type Store interface {
	Key() string
	GetDead(ctx context.Context) ([]string, error)
	SaveRaw(ctx context.Context, ttl time.Duration, proxyURLs ...string) (int, error)
	SaveDead(ctx context.Context, ttl time.Duration, proxyURLs ...string) (int, error)
	MarkExhausted(ctx context.Context, proxyURL string, cooldown time.Duration) error
}

// Hooks fornece callbacks opcionais de observabilidade para o Harvester e HarvestWithOptions.
// Todos os campos são opcionais (nil = no-op).
type Hooks struct {
	OnCollected    func(delta int)
	OnPendingDelta func(delta int)
	OnValidatedOK  func(proxyURL string)
	OnDiscarded    func(proxyURL string, errMsg string, statusCode int, quotaExhausted bool)
	OnDebug        func(format string, args ...interface{})
	OnWarn         func(format string, args ...interface{})
}

func (h *Hooks) collected(delta int) {
	if h != nil && h.OnCollected != nil {
		h.OnCollected(delta)
	}
}

func (h *Hooks) pendingDelta(delta int) {
	if h != nil && h.OnPendingDelta != nil {
		h.OnPendingDelta(delta)
	}
}

func (h *Hooks) validatedOK(proxyURL string) {
	if h != nil && h.OnValidatedOK != nil {
		h.OnValidatedOK(proxyURL)
	}
}

func (h *Hooks) discarded(proxyURL, errMsg string, statusCode int, quotaExhausted bool) {
	if h != nil && h.OnDiscarded != nil {
		h.OnDiscarded(proxyURL, errMsg, statusCode, quotaExhausted)
	}
}

func (h *Hooks) debugf(format string, args ...interface{}) {
	if h != nil && h.OnDebug != nil {
		h.OnDebug(format, args...)
	}
}

func (h *Hooks) warnf(format string, args ...interface{}) {
	if h != nil && h.OnWarn != nil {
		h.OnWarn(format, args...)
	}
}
