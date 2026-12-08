package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/nt-neil/shentu/detect"
	"github.com/nt-neil/shentu/hostenv"
	"github.com/nt-neil/shentu/tools"
)

// Proposal buttons (phase 2, B). After a Telegram answer that dispatched
// sub-agents, each address they proposed to block is checked as block_ip
// from Telegram would check it (tools.RemoteBlockCheck); one that passes
// gets a button, any other is listed with the check's fixed word only. A
// button carries the dispatch id and the proposal's seq, never the address.
// Pressing it reads the proposal back from the archive and runs every check
// again, then the button confirmation (never skipped, [bot] confirm = 4
// included), then block_ip, whose Run checks once more. A button works once,
// for its pairing only, within buttonTTL of its dispatch.

const maxProposalButtons = 5

// pressCheckTimeout bounds the checks a press runs before it asks for ✅:
// past it the press is refused with a word, never left without an answer.
// Tests shorten it.
var pressCheckTimeout = time.Minute

// proposalArchive is what the buttons read of the dispatch archive
// (dispatchStore).
type proposalArchive interface {
	Get(id string) (dispatchRecord, error)
	Proposal(ref proposalRef) (dispatchRecord, proposalRecord, error)
}

// buttonSet is the buttons offered under one dispatch, kept in bot.json so a
// press is checked against what was offered, after a restart too.
type buttonSet struct {
	Pair string         `json:"pair"` // the pairing they were offered to (user id @ paired time)
	At   time.Time      `json:"at"`   // the dispatch's time: they expire buttonTTL after it
	IPs  map[int]string `json:"ips"`  // seq -> the canonical address offered
	Used map[int]bool   `json:"used,omitempty"`
}

// offerCheckTimeout bounds the checks offerProposals runs before it sends
// the buttons (a var for tests).
var offerCheckTimeout = 90 * time.Second

// The checks and the block itself; tests replace them.
var (
	blockCheck = tools.RemoteBlockCheck
	blockRun   = func(ctx context.Context, env *tools.Env, args []byte) (any, error) {
		t, _ := tools.Find("block_ip")
		return t.Run(ctx, env, args)
	}
)

func pairKey(st botState) string { return fmt.Sprintf("%d@%d", st.UserID, st.PairedAt.UnixNano()) }

// proposalCode is the fixed word for one proposal now: not_canonical for an
// address the sub-agent wrote another way, else RemoteBlockCheck's.
func (b *bot) proposalCode(ctx context.Context, p proposalRecord) (preview string, ip net.IP, code tools.BlockCode) {
	ip = net.ParseIP(p.IP)
	if p.Loose || ip == nil || hostenv.CanonicalIP(p.IP) != p.IP || p.Action != proposeBlockIP {
		return "", nil, tools.BlockNotCanonical
	}
	env := *b.env
	env.Remote = true
	preview, code, _ = blockCheck(ctx, &env, ip)
	return preview, ip, code
}

// offerProposals sends the proposals of dispatch id with a button for each
// that passes the checks now (at most maxProposalButtons). owner is the
// pairing the answer belonged to; origin is the dispatch's that may be
// offered (originTelegram for the bot's own answer, originAuto for C).
func (b *bot) offerProposals(ctx context.Context, chat int64, id, owner, origin string) {
	if b.archive == nil || id == "" || !b.canAct && origin != originAuto {
		return
	}
	rec, err := b.archive.Get(id)
	if err != nil || rec.Origin != origin || time.Since(rec.TS) > buttonTTL {
		return
	}
	var lines, unsaved []string // unsaved: the lines if the buttons cannot be kept
	var rows [][]map[string]string
	set := &buttonSet{Pair: owner, At: rec.TS, IPs: map[int]string{}}
	// The checks of all proposals together end by offerCheckTimeout: one
	// not done by then is listed as timeout, without a button.
	cctx, cancel := context.WithTimeout(ctx, offerCheckTimeout)
	defer cancel()
	for _, s := range rec.Subs {
		for _, p := range s.Proposals {
			_, ip, code := b.proposalCode(cctx, p)
			addr := detect.Printable(p.IP)
			switch {
			case code != tools.BlockOK:
				lines = append(lines, fmt.Sprintf("%d. %s — "+b.t("prop_nobutton"), p.Seq, addr, b.blockWord(code)))
			case !b.canAct: // an automatic dispatch's, for a service that cannot act: the reasons only
				lines = append(lines, fmt.Sprintf("%d. %s — %s", p.Seq, addr, b.t("prop_noact")))
			case len(rows) == maxProposalButtons:
				lines = append(lines, fmt.Sprintf("%d. %s — %s", p.Seq, addr, b.t("prop_more")))
			default:
				lines = append(lines, fmt.Sprintf("%d. %s — %s", p.Seq, addr, b.t("prop_button")))
				unsaved = append(unsaved, fmt.Sprintf("%d. %s — "+b.t("prop_nobutton"), p.Seq, addr, b.blockWord(tools.BlockStateError)))
				ref := proposalRef{Dispatch: id, Seq: p.Seq}
				rows = append(rows, []map[string]string{{"text": fmt.Sprintf(b.t("prop_block"), ip), "callback_data": ref.String()}})
				set.IPs[p.Seq] = ip.String()
			}
		}
	}
	if len(lines) == 0 {
		return
	}
	var kb any
	if len(rows) > 0 {
		ok := true
		err := withBotState(b.cfg.StateDir, func(s *botState) error {
			if pairKey(*s) != owner || s.Paused != "" { // the pairing changed meanwhile, or the bot stopped
				ok = false
				return nil
			}
			for k, v := range s.Buttons {
				if time.Since(v.At) > buttonTTL {
					delete(s.Buttons, k)
				}
			}
			if s.Buttons == nil {
				s.Buttons = map[string]*buttonSet{}
			}
			s.Buttons[id] = set
			return nil
		})
		switch {
		case !ok:
			return
		case err != nil:
			// A button bot.json does not hold could not be checked when
			// pressed: the reasons only.
			n := 0
			for i, l := range lines {
				if strings.HasSuffix(l, b.t("prop_button")) {
					lines[i], n = unsaved[n], n+1
				}
			}
		default:
			kb = map[string]any{"inline_keyboard": rows}
		}
	}
	title := "prop_title"
	if origin == originAuto {
		title = "prop_title_auto"
	}
	b.send(ctx, chat, fmt.Sprintf(b.t(title), id)+"\n"+strings.Join(lines, "\n"), kb)
}

// offerAutoButtons is how an automatic incident dispatch (C) offers its
// proposals: from the patrol, to the paired chat, as the bot's answers do,
// once the record is in the archive. Nothing is sent without a paired,
// running bot ([bot] interaction >= 3). A service that did not start able
// to change the firewall (bot.json's can_act) gets the reasons, no buttons;
// the press is the bot service's, with every check there.
func offerAutoButtons(ctx context.Context, cfg *Config, env *tools.Env, id string) error {
	token := botToken(cfg)
	if token == "" || cfg.Bot.Interaction < 3 {
		return nil
	}
	var st botState
	if err := withBotState(cfg.StateDir, func(s *botState) error { st = *s; return nil }); err != nil {
		return err
	}
	if st.UserID == 0 || st.ChatID == 0 || st.Paused != "" {
		return nil
	}
	b := &bot{cfg: cfg, env: env, token: token, api: telegramBotAPI, hc: &http.Client{Timeout: 30 * time.Second},
		archive: newDispatchStore(cfg), canAct: st.CanAct && cfg.Bot.Interaction >= 3}
	b.offerProposals(ctx, st.ChatID, id, pairKey(st), originAuto)
	b.offerFeedback(ctx, st.ChatID, id, pairKey(st), originAuto)
	return nil
}

// pressProposal handles a press of a proposal button by the paired user.
func (b *bot) pressProposal(ctx context.Context, st botState, ref proposalRef) {
	chat := st.ChatID
	entry := logEntry{Actor: "bot", Tool: "block_ip", Dispatch: ref.Dispatch, Origin: "dispatch_button", Args: ref.String()}
	refuse := func(why string, text string) {
		entry.Error = why
		b.log.write(entry)
		b.send(ctx, chat, text, nil)
	}
	if !b.canAct || b.archive == nil {
		refuse("proposal buttons are off (interaction < 3 or no CAP_NET_ADMIN)", b.t("prop_gone"))
		return
	}
	if !openNow(b.cfg.Bot.Protection, time.Now()) {
		b.send(ctx, chat, b.t("closed"), nil)
		return
	}
	b.mu.Lock()
	if b.busy {
		word := b.busyWord(st, true)
		b.mu.Unlock()
		b.send(ctx, chat, b.t(word), nil) // the button stays: nothing was decided
		return
	}
	b.busy = true
	b.mu.Unlock()
	// Taken before anything else: a second press of the same button, now or
	// after a restart, finds it used.
	offered, why := "", "no such button"
	err := withBotState(b.cfg.StateDir, func(s *botState) error {
		set := s.Buttons[ref.Dispatch]
		switch {
		case set == nil:
		case set.Pair != pairKey(st) || pairKey(*s) != pairKey(st):
			why = "the button was offered to another pairing"
		case time.Since(set.At) > buttonTTL:
			why = "the button expired"
		case set.IPs[ref.Seq] == "":
			why = "no such button"
		case set.Used[ref.Seq]:
			why = "the button was already pressed"
		default:
			if set.Used == nil {
				set.Used = map[int]bool{}
			}
			set.Used[ref.Seq] = true
			offered, why = set.IPs[ref.Seq], ""
		}
		return nil
	})
	go func() {
		defer func() { b.mu.Lock(); b.busy = false; b.mu.Unlock() }()
		defer func() { // whatever happens below, the press gets an answer and a log line
			if r := recover(); r != nil {
				refuse("the press failed: "+tools.Cut(mask(fmt.Sprint(r)), 300), b.t("prop_failed")) // masked like every reason logged
			}
		}()
		if err != nil {
			// Used is not on disk: the button could be pressed again.
			refuse("the button's use could not be saved: "+mask(err.Error()), b.t("prop_unsaved"))
			return
		}
		if why != "" {
			refuse(why, b.t("prop_gone"))
			return
		}
		rec, p, err := b.archive.Proposal(ref)
		switch {
		case err != nil:
			refuse("the proposal could not be read back: "+mask(err.Error()), b.t("prop_gone"))
			return
		case rec.Origin != originTelegram && rec.Origin != originAuto || time.Since(rec.TS) > buttonTTL:
			refuse("the dispatch is not a Telegram or automatic one within the button's time", b.t("prop_gone"))
			return
		case p.IP != offered:
			refuse("the archive's address differs from the one the button was offered for", b.t("prop_gone"))
			return
		}
		// Said at once: the checks below can take a while, and a press must
		// never look ignored. The log notes the press before them, too.
		b.log.write(logEntry{Actor: "bot", Tool: "proposal_press", Dispatch: ref.Dispatch, Origin: "dispatch_button", Args: ref.String(), OK: true})
		b.send(ctx, chat, fmt.Sprintf(b.t("prop_checking"), detect.Printable(p.IP)), nil)
		// From the start: RemoteRefused, Preview, blockGate (remoteGate), within pressCheckTimeout.
		cctx, ccancel := context.WithTimeout(ctx, pressCheckTimeout)
		preview, ip, code := b.proposalCode(cctx, p)
		late := errors.Is(cctx.Err(), context.DeadlineExceeded) // read before the cancel below, which always sets it
		ccancel()
		if ctx.Err() != nil { // the bot stopped during the checks: not refused, nothing more can be said
			entry.Error = "the bot stopped during the checks"
			b.log.write(entry)
			return
		}
		if late {
			code = tools.BlockTimeout // not checked in time: refused, not asked, and said so
		}
		if code != tools.BlockOK {
			refuse("refused at press: "+string(code), fmt.Sprintf(b.t("prop_refused"), detect.Printable(p.IP), b.blockWord(code)))
			return
		}
		entry.Preview = mask(preview)
		if !b.confirm(ctx, chat, "block_ip", preview, true) {
			entry.Error = "declined by operator"
			if ctx.Err() != nil { // no answer came: the bot stopped while it waited for ✅
				entry.Error = "the bot stopped before it was confirmed"
			}
			b.log.write(entry)
			return
		}
		entry.Confirmed = true
		env := *b.env
		env.Remote = true
		tctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		res, err := blockRun(tctx, &env, tools.ProposalBlockArgs(ip))
		if err != nil {
			// The message is for the log: a refusal quotes what attackers
			// logged. The chat gets its fixed word, or that it failed.
			entry.Error = mask(err.Error())
			b.log.write(entry)
			if code, ok := tools.RefusalCode(err); ok {
				text := fmt.Sprintf(b.t("prop_refused"), detect.Printable(p.IP), b.blockWord(code))
				// refused before anything was changed, for the count of blocks
				// only (its cap, or its record: ErrBlockCount), which may pass
				// later: the button is not spent. Any other refusal, state
				// errors included (gateway, the operator, unread logs), spends it.
				if (code == tools.BlockRateLimit || errors.Is(err, tools.ErrBlockCount)) && b.unspend(ref) {
					text += "\n" + b.t("prop_again")
				}
				b.send(ctx, chat, text, nil)
			} else {
				b.send(ctx, chat, b.t("prop_failed"), nil)
			}
			return
		}
		entry.OK = true
		b.log.write(entry)
		done := "prop_blocked"
		if tools.HostGOOS == "darwin" { // the patrol ends pf's blocks (M3); pf's states are cut (S-384-5)
			done = "prop_blocked_pf"
			if r, _ := res.(map[string]any); r["connections_cut"] != true {
				done = "prop_blocked_pf_nocut"
			}
		}
		text := ""
		if tools.HostGOOS == "linux" { // ss -K cut the TCP connections already made, read back (t1)
			text = fmt.Sprintf(b.t("prop_blocked_cut"), ip)
			if r, _ := res.(map[string]any); r["connections_cut"] != true {
				why, _ := r["connections_why"].(string)
				text = fmt.Sprintf(b.t("prop_blocked_nocut"), ip, b.cutWhy(why))
			}
		}
		if text == "" {
			text = fmt.Sprintf(b.t(done), ip)
		}
		b.send(ctx, chat, text, nil)
	}()
}

// unspend makes a pressed button pressable again (within its time, for the
// same pairing); false when that could not be saved.
func (b *bot) unspend(ref proposalRef) bool {
	return withBotState(b.cfg.StateDir, func(s *botState) error {
		if set := s.Buttons[ref.Dispatch]; set != nil {
			delete(set.Used, ref.Seq)
		}
		return nil
	}) == nil
}

// cutWords say why the connections already made were not cut (S-412-1),
// as the CHANGELOG does.
var cutWords = map[string][2]string{
	tools.CutNoSS:      {"ss (iproute2) is not installed", "沒有安裝 ss（iproute2）"},
	tools.CutUnread:    {"ss could not check them afterwards", "事後無法用 ss 確認"},
	tools.CutStillOpen: {"they were still open afterwards: the system does not support closing them", "事後仍有連線：系統不支援關閉連線"},
}

func (b *bot) cutWhy(why string) string {
	w, ok := cutWords[why]
	if !ok {
		w = [2]string{"not known", "原因不明"}
	}
	if b.zh() {
		return w[1]
	}
	return w[0]
}

// blockWord is a BlockCode as the operator reads it.
func (b *bot) blockWord(code tools.BlockCode) string {
	if w, ok := blockWords[code]; ok {
		if b.zh() {
			return w[1]
		}
		return w[0]
	}
	return string(code)
}

var blockWords = map[tools.BlockCode][2]string{
	tools.BlockUnverified:   {"its records cannot be believed (unverified)", "紀錄來源不可信（unverified）"},
	tools.BlockOverflow:     {"only in an overflow summary (overflow)", "只出現在溢出彙總（overflow）"},
	tools.BlockWeak:         {"attempts not strong enough (weak)", "攻擊跡象不足（weak）"},
	tools.BlockInternal:     {"an internal or own address (internal)", "內部或本機位址（internal）"},
	tools.BlockLockout:      {"gateway, DNS or an SSH session (lockout)", "閘道、DNS 或 SSH 連線中的位址（lockout）"},
	tools.BlockNotCanonical: {"the address was written another way (not_canonical)", "位址寫法不標準（not_canonical）"},
	tools.BlockNoEvidence:   {"no verified evidence (no_evidence)", "沒有查證過的證據（no_evidence）"},
	tools.BlockStateError:   {"the records could not be read (state_error)", "紀錄讀不到（state_error）"},
	tools.BlockTimeout:      {"not checked in time (timeout)", "來不及檢查（timeout）"},
	tools.BlockUnsupported:  {"blocking does not work on this platform (unsupported)", "這個平台不支援封鎖（unsupported）"},
	tools.BlockRateLimit:    {"Shentu blocked as many addresses as [tools] block_max_per_hour or block_max_per_day allows for a button; block it from the server, or later (block_rate_limit)", "Shentu 封鎖的位址數已達 [tools] block_max_per_hour 或 block_max_per_day 對按鈕的上限；請在伺服器上封鎖，或稍後再試（block_rate_limit）"},
}
