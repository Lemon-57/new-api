package pluginkit

import (
	"cmp"
	"context"
	"iter"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/MoeForge/moejs"
)

const missingModerationKeyword = ^uint32(0)
const moderationKeywordCancelInterval = 4 << 10

type moderationKeywordList struct {
	words                []string
	caseInsensitiveCount int
	longestCodePoints    int
	once                 sync.Once
	matcher              *moderationKeywordMatcher
}

func newModerationKeywordList(words []string) *moderationKeywordList {
	list := &moderationKeywordList{words: words}
	seen := make(map[string]struct{}, len(words))
	for _, word := range words {
		seen[strings.ToLower(word)] = struct{}{}
		list.longestCodePoints = max(list.longestCodePoints, utf8.RuneCountInString(word))
	}
	list.caseInsensitiveCount = len(seen)
	return list
}

type moderationKeywordNode struct {
	failure, best, edgeStart uint32
	edgeCount                uint16
}

type moderationKeywordEdge struct {
	target uint32
	label  byte
}

type moderationKeywordLink struct {
	moderationKeywordEdge
	next uint32
}

type moderationKeywordMatcher struct {
	root  [256]uint32
	nodes []moderationKeywordNode
	edges []moderationKeywordEdge
}

func compileModerationKeywordMatcher(words []string) *moderationKeywordMatcher {
	matcher := &moderationKeywordMatcher{nodes: []moderationKeywordNode{{best: missingModerationKeyword}}}
	links := []moderationKeywordLink{{}}
	for index, word := range words {
		lowered := strings.ToLower(word)
		state := uint32(0)
		for offset := range len(lowered) {
			label := lowered[offset]
			target := matcher.root[label]
			if state != 0 {
				target = 0
				for link := matcher.nodes[state].edgeStart; link != 0; link = links[link].next {
					if links[link].label == label {
						target = links[link].target
						break
					}
				}
			}
			if target == 0 {
				target = uint32(len(matcher.nodes))
				matcher.nodes = append(matcher.nodes, moderationKeywordNode{best: missingModerationKeyword})
				if state == 0 {
					matcher.root[label] = target
				} else {
					links = append(links, moderationKeywordLink{moderationKeywordEdge{target: target, label: label}, matcher.nodes[state].edgeStart})
					matcher.nodes[state].edgeStart = uint32(len(links) - 1)
				}
			}
			state = target
		}
		if state != 0 {
			matcher.nodes[state].best = min(matcher.nodes[state].best, uint32(index))
		}
	}
	matcher.edges = make([]moderationKeywordEdge, 0, len(links)-1)
	for index := range matcher.nodes {
		node := &matcher.nodes[index]
		start := len(matcher.edges)
		for link := node.edgeStart; link != 0; link = links[link].next {
			matcher.edges = append(matcher.edges, links[link].moderationKeywordEdge)
		}
		node.edgeStart, node.edgeCount = uint32(start), uint16(len(matcher.edges)-start)
		slices.SortFunc(matcher.edges[start:], func(left, right moderationKeywordEdge) int { return cmp.Compare(left.label, right.label) })
	}
	queue := make([]uint32, 0, len(matcher.nodes)-1)
	for _, target := range matcher.root {
		if target != 0 {
			queue = append(queue, target)
		}
	}
	for index := 0; index < len(queue); index++ {
		state := queue[index]
		for _, edge := range matcher.children(state) {
			fallback := matcher.advance(matcher.nodes[state].failure, edge.label)
			node := &matcher.nodes[edge.target]
			node.failure, node.best = fallback, min(node.best, matcher.nodes[fallback].best)
			queue = append(queue, edge.target)
		}
	}
	return matcher
}

func (matcher *moderationKeywordMatcher) children(state uint32) []moderationKeywordEdge {
	node := matcher.nodes[state]
	return matcher.edges[node.edgeStart : node.edgeStart+uint32(node.edgeCount)]
}

func (matcher *moderationKeywordMatcher) advance(state uint32, label byte) uint32 {
	for state != 0 {
		edges := matcher.children(state)
		index, found := slices.BinarySearchFunc(edges, label, func(edge moderationKeywordEdge, label byte) int { return cmp.Compare(edge.label, label) })
		if found {
			return edges[index].target
		}
		state = matcher.nodes[state].failure
	}
	return matcher.root[label]
}

func (list *moderationKeywordList) match(ctx context.Context, text string) (string, error) {
	if text == "" {
		return "", ctx.Err()
	}
	return list.matchParts(ctx, func(yield func(string) bool) { yield(text) })
}

func (list *moderationKeywordList) matchParts(ctx context.Context, parts iter.Seq[string]) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(list.words) == 0 {
		return "", nil
	}
	list.once.Do(func() { list.matcher = compileModerationKeywordMatcher(list.words) })
	best, state := missingModerationKeyword, uint32(0)
	for part := range parts {
		lowered := strings.ToLower(part)
		for offset := range len(lowered) {
			if offset%moderationKeywordCancelInterval == 0 {
				if err := ctx.Err(); err != nil {
					return "", err
				}
			}
			state = list.matcher.advance(state, lowered[offset])
			best = min(best, list.matcher.nodes[state].best)
			if best == 0 {
				return list.words[0], ctx.Err()
			}
		}
	}
	if best == missingModerationKeyword {
		return "", ctx.Err()
	}
	return list.words[best], ctx.Err()
}

func (call *runtimeCall) matchModerationKeyword(realm *moejs.Realm, argument moejs.Value) (moejs.Value, error) {
	if call.engine.key != "content-moderation" || !call.engine.moderationInput || call.hook != "ingress" || call.transform == nil {
		return moejs.Undefined(), realm.TypeError("utils.matchModerationKeyword is available only in content moderation ingress")
	}
	if !argument.IsString() {
		return moejs.Undefined(), realm.TypeError("utils.matchModerationKeyword requires text")
	}
	list := instanceKeywordsOf(call.engine.key, call.transform).lists["auditKeywords"]
	var keyword, text string
	if list != nil && list.moderation != nil {
		text = argument.AsString().GoString()
		var err error
		if parts := call.transform.moderationRequest.fullModerationKeywordParts(call.ctx, text); parts != nil {
			keyword, err = list.moderation.matchParts(call.ctx, parts)
		} else {
			keyword, err = list.moderation.match(call.ctx, text)
		}
		if err != nil {
			return moejs.Undefined(), err
		}
	}
	if call.transform.ModerationKeyword != nil {
		if keyword == "" {
			text = ""
		}
		call.transform.ModerationKeyword(keyword, text)
	}
	return moejs.Bool(keyword != ""), nil
}
