package analytics

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
)

// mergeAlert 在一个原始产品、周期、观察点和原生号内合并已证实副本。
// 保留最高修订的全部通道，原始内容不一致时只给出冲突线索，不采用先到者的判断。
func mergeAlert(id string, records []Observation, calls map[string]string) (AlertRow, bool, error) {
	orderObservations(records)
	var current, withdrawn int64
	for _, o := range records {
		a := o.Alert
		if a.Withdrawn {
			withdrawn = max(withdrawn, a.Revision)
		} else {
			current = max(current, a.Revision)
		}
	}
	if current == withdrawn {
		return AlertRow{}, false, errors.New("告警撤回与同修订观察冲突")
	}
	if current < withdrawn {
		return AlertRow{}, false, nil
	}

	first := records[0]
	row := AlertRow{ID: id, Source: first.Source, Epoch: first.Epoch, Sensor: first.Sensor, NativeID: first.Alert.NativeID}
	var fact Alert
	conflict := false
	for _, o := range records {
		a := *o.Alert
		if a.Revision != current {
			continue
		}
		if len(row.Origins) >= 64 {
			return AlertRow{}, false, errors.New("单条告警的有效引用超过 64 份")
		}
		row.Origins = append(row.Origins, origin(o, a.Revision, a.Channel))
		row.Retries += o.Retries
		if row.ReceivedAt.IsZero() || o.ReceivedAt.Before(row.ReceivedAt) {
			row.ReceivedAt = o.ReceivedAt
		}

		// 只有交付通道、交付号和原件引用可以不同。来源重试由受理端按原文判断。
		a.Channel = ""
		if row.Deliveries == 0 {
			fact = a
		} else if !reflect.DeepEqual(fact, a) {
			conflict = true
		}
		row.Deliveries++
	}
	if conflict {
		row.Gap, row.Reason = "conflict", "source_conflict"
		row.Severity, row.Confidence, row.Direction = "unmapped", "uncertain", "unknown"
		return row, true, nil
	}
	row.Copies = row.Deliveries - 1
	row.RuleID, row.RuleVersion, row.Level, row.Severity = fact.RuleID, fact.RuleVersion, fact.Level, fact.Severity
	row.Confidence, row.Direction, row.BusinessID, row.ObjectID = fact.Confidence, fact.Direction, fact.BusinessID, fact.ObjectID
	row.Suppressed, row.ObservedAt, row.TransactionID = fact.Suppressed, copyValue(fact.ObservedAt), fact.TransactionID
	switch {
	case row.NativeID == "":
		row.Gap = "origin_unknown"
	case row.ObservedAt == nil:
		row.Gap = "time_unknown"
	case row.Confidence != "verified" || row.Direction == "unknown" || row.ObjectID == "":
		row.Gap = "identity_unknown"
	}
	// 同源明确引用不依赖时间接近。缺时仍能回查，但不能据此进入发生时间窗。
	if row.TransactionID != "" && row.NativeID != "" && row.Confidence == "verified" {
		row.CallID = calls[transactionKey(row.Source, row.Epoch, row.Sensor, row.TransactionID, "", "", "")]
	}
	row.Reason = row.Gap
	return row, true, nil
}

// correlate 在每个对象、业务和方向内建立互不重叠的事件，原地写入每条告警的判定理由。
// 只统计原始产品实例，其他通道、生产周期或观察点均不增加独立来源数。
func correlate(rule Rule, rows []AlertRow) []Incident {
	groups := make(map[[3]string][]int)
	for i := range rows {
		row := &rows[i]
		if row.Gap != "" {
			continue
		}
		id := [3]string{row.ObjectID, row.BusinessID, row.Direction}
		groups[id] = append(groups[id], i)
	}
	result := []Incident{}
	window := time.Duration(rule.WindowSeconds) * time.Second
	for _, group := range groups {
		slices.SortFunc(group, func(a, b int) int {
			if n := rows[a].ObservedAt.Compare(*rows[b].ObservedAt); n != 0 {
				return n
			}
			return strings.Compare(rows[a].ID, rows[b].ID)
		})
		// 右端只前移。独立来源不足时只剔除首条，再检查下个窗口，避免同源高频告警造成平方级扫描。
		counts := make(map[string]int)
		end := 0
		for start := 0; start < len(group); {
			first := &rows[group[start]]
			for end < len(group) && rows[group[end]].ObservedAt.Sub(*first.ObservedAt) < window {
				counts[rows[group[end]].Source]++
				end++
			}
			if end-start < rule.MinFacts || len(counts) < rule.MinSources {
				first.Reason = "insufficient_facts"
				if end-start >= rule.MinFacts {
					first.Reason = "insufficient_sources"
				}
				counts[first.Source]--
				if counts[first.Source] == 0 {
					delete(counts, first.Source)
				}
				start++
				continue
			}
			// 这里只发布规则结果。人工处置、立单和通知均由管理库独立决定。
			x := Incident{ID: key("incident", strconv.FormatInt(rule.Revision, 10), first.ID), RuleRevision: rule.Revision,
				ObjectID: first.ObjectID, BusinessID: first.BusinessID, Direction: first.Direction, ObservedAt: *first.ObservedAt,
				ReceivedAt: first.ReceivedAt, Sources: slices.Sorted(maps.Keys(counts)), AlertIDs: make([]string, 0, end-start)}
			for _, index := range group[start:end] {
				row := &rows[index]
				x.AlertIDs = append(x.AlertIDs, row.ID)
				if row.ReceivedAt.Before(x.ReceivedAt) {
					x.ReceivedAt = row.ReceivedAt
				}
				row.IncidentID, row.Reason = x.ID, "threshold_met"
			}
			result = append(result, x)
			clear(counts)
			start = end
		}
	}
	slices.SortFunc(result, func(a, b Incident) int { return strings.Compare(a.ID, b.ID) })
	return result
}
