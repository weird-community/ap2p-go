package wasm

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

//go:embed ap2p_core.wasm
var wasmBinary []byte

type rpcRequest struct {
	Op         string         `json:"op"`
	EntropyB64 string         `json:"entropy_b64,omitempty"`
	Args       map[string]any `json:"args,omitempty"`
}

type rpcResponse struct {
	OK  bool            `json:"ok"`
	Res json.RawMessage `json:"res,omitempty"`
	Err string          `json:"err,omitempty"`
}

const (
	maxRPCRequestBytes = 4 * 1024 * 1024
	maxMemoryPages     = 4096 // 256 MiB lazy ceiling
)

// Engine wraps a single wazero instance of ap2p_core.wasm guarded by a mutex.
// If any guest export call traps, the runtime is closed and re-instantiated
// with an incremented handle epoch so stale caller handles never alias new ones.
type Engine struct {
	mu        sync.Mutex
	rt        wazero.Runtime
	mod       api.Module
	fnAlloc   api.Function
	fnPtr     api.Function
	fnLen     api.Function
	fnFree    api.Function
	fnInv     api.Function
	epoch     uint8
	exhausted bool
}

var (
	defaultOnce   sync.Once
	defaultEngine *Engine
	defaultErr    error
)

func (e *Engine) initLocked(ctx context.Context) error {
	if e.exhausted {
		return errors.New("wasm engine reset limit exhausted")
	}
	rtCfg := wazero.NewRuntimeConfig().WithMemoryLimitPages(maxMemoryPages)
	rt := wazero.NewRuntimeWithConfig(ctx, rtCfg)
	mod, err := rt.InstantiateWithConfig(ctx, wasmBinary, wazero.NewModuleConfig().WithName("ap2p_core"))
	if err != nil {
		_ = rt.Close(ctx)
		return fmt.Errorf("instantiate ap2p_core.wasm: %w", err)
	}
	fnAlloc := mod.ExportedFunction("ap2p_buf_alloc")
	fnPtr := mod.ExportedFunction("ap2p_buf_ptr")
	fnLen := mod.ExportedFunction("ap2p_buf_len")
	fnFree := mod.ExportedFunction("ap2p_buf_free")
	fnInv := mod.ExportedFunction("ap2p_invoke")
	if fnAlloc == nil || fnPtr == nil || fnLen == nil || fnFree == nil || fnInv == nil {
		_ = rt.Close(ctx)
		return errors.New("ap2p_core.wasm missing required RPC exports")
	}
	e.rt = rt
	e.mod = mod
	e.fnAlloc = fnAlloc
	e.fnPtr = fnPtr
	e.fnLen = fnLen
	e.fnFree = fnFree
	e.fnInv = fnInv
	if e.epoch > 0 {
		initBytes, err := json.Marshal(rpcRequest{
			Op:   "set_handle_epoch",
			Args: map[string]any{"epoch": uint32(e.epoch)},
		})
		if err != nil {
			_ = rt.Close(ctx)
			e.clearLocked()
			return err
		}
		if _, err := e.invokeBytesLocked(ctx, initBytes); err != nil {
			_ = rt.Close(ctx)
			e.clearLocked()
			return err
		}
	}
	return nil
}

func (e *Engine) clearLocked() {
	e.rt = nil
	e.mod = nil
	e.fnAlloc = nil
	e.fnPtr = nil
	e.fnLen = nil
	e.fnFree = nil
	e.fnInv = nil
}

func (e *Engine) resetLocked(ctx context.Context) {
	if e.rt != nil {
		_ = e.rt.Close(ctx)
		e.clearLocked()
		if e.epoch == 255 {
			e.exhausted = true
		} else {
			e.epoch++
		}
	}
}

// ResetForTest closes the active runtime and advances the handle epoch.
func (e *Engine) ResetForTest() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resetLocked(context.Background())
}

// Default returns the lazily initialized process-wide Engine.
func Default() (*Engine, error) {
	defaultOnce.Do(func() {
		ctx := context.Background()
		eng := &Engine{}
		if err := eng.initLocked(ctx); err != nil {
			defaultErr = err
			return
		}
		defaultEngine = eng
	})
	return defaultEngine, defaultErr
}

// Invoke sends a JSON RPC request with 64 bytes of fresh CSPRNG entropy.
func (e *Engine) Invoke(op string, args map[string]any, needEntropy bool) (json.RawMessage, error) {
	req := rpcRequest{Op: op, Args: args}
	if needEntropy {
		ent := make([]byte, 64)
		if _, err := rand.Read(ent); err != nil {
			return nil, fmt.Errorf("crypto/rand.Read: %w", err)
		}
		req.EntropyB64 = base64.StdEncoding.EncodeToString(ent)
		clear(ent)
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	defer clear(reqBytes)
	if len(reqBytes) > maxRPCRequestBytes {
		return nil, errors.New("wasm RPC request exceeds size limit")
	}

	ctx := context.Background()
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.rt == nil {
		if err := e.initLocked(ctx); err != nil {
			return nil, err
		}
	}
	return e.invokeBytesLocked(ctx, reqBytes)
}

func (e *Engine) invokeBytesLocked(ctx context.Context, reqBytes []byte) (json.RawMessage, error) {
	res, err := e.fnAlloc.Call(ctx, uint64(len(reqBytes)))
	if err != nil {
		e.resetLocked(ctx)
		return nil, err
	}
	reqID := uint32(res[0])
	ptrRes, err := e.fnPtr.Call(ctx, uint64(reqID))
	if err != nil {
		e.resetLocked(ctx)
		return nil, err
	}
	reqPtr := uint32(ptrRes[0])
	if !e.mod.Memory().Write(reqPtr, reqBytes) {
		_, _ = e.fnFree.Call(ctx, uint64(reqID))
		return nil, errors.New("wasm memory write out of bounds")
	}

	invRes, err := e.fnInv.Call(ctx, uint64(reqID))
	if err != nil {
		e.resetLocked(ctx)
		return nil, err
	}
	respID := uint32(invRes[0])
	defer func() {
		if e.fnFree != nil {
			if _, err := e.fnFree.Call(ctx, uint64(respID)); err != nil {
				e.resetLocked(ctx)
			}
		}
	}()

	rPtrRes, err := e.fnPtr.Call(ctx, uint64(respID))
	if err != nil {
		e.resetLocked(ctx)
		return nil, err
	}
	rLenRes, err := e.fnLen.Call(ctx, uint64(respID))
	if err != nil {
		e.resetLocked(ctx)
		return nil, err
	}
	rawResp, ok := e.mod.Memory().Read(uint32(rPtrRes[0]), uint32(rLenRes[0]))
	if !ok {
		return nil, errors.New("wasm memory read out of bounds")
	}
	var out rpcResponse
	if err := json.Unmarshal(rawResp, &out); err != nil {
		return nil, fmt.Errorf("bad wasm response JSON: %w", err)
	}
	if !out.OK {
		return nil, errors.New(out.Err)
	}
	return out.Res, nil
}
