package analytics

import (
	"errors"
	"reflect"
	"time"
)

// pairTransaction 分别保留请求和响应的最高修订。整笔撤回使此前两侧失效，之后的补件不能复活旧侧。
// 返回来源事务、待核对的尝试别名和是否仍有效。冲突保留引用但不参与计量。
func pairTransaction(rule Rule, id string, records []Observation) (TransactionRow, string, bool, error) {
	orderObservations(records)
	var requestRevision, responseRevision, withdrawn int64
	for _, o := range records {
		t := o.Transaction
		if t.Withdrawn {
			withdrawn = max(withdrawn, t.Revision)
		}
		if t.Request != nil {
			requestRevision = max(requestRevision, t.Revision)
		}
		if t.Response != nil {
			responseRevision = max(responseRevision, t.Revision)
		}
	}
	if withdrawn > 0 && (withdrawn == requestRevision || withdrawn == responseRevision) {
		return TransactionRow{}, "", false, errors.New("事务撤回与同修订观察冲突")
	}
	if max(requestRevision, responseRevision) <= withdrawn {
		return TransactionRow{}, "", false, nil
	}

	first := records[0]
	row := TransactionRow{ID: id, Source: first.Source, Epoch: first.Epoch, Sensor: first.Sensor, NativeID: first.Transaction.NativeID,
		Primary: rule.PrimarySource == first.Source && rule.PrimarySensor == first.Sensor, Links: []Link{}}
	var request *Request
	var response *Response
	conflict := false
	attempt := ""
	for _, o := range records {
		t := o.Transaction
		if t.Withdrawn || t.Revision <= withdrawn {
			continue
		}
		hasRequest := t.Request != nil && t.Revision == requestRevision
		hasResponse := t.Response != nil && t.Revision == responseRevision
		if !hasRequest && !hasResponse {
			continue
		}
		if len(row.Origins) >= 64 {
			return TransactionRow{}, "", false, errors.New("单笔来源事务的有效引用超过 64 份")
		}
		row.Origins = append(row.Origins, origin(o, t.Revision, ""))
		row.Observations++
		row.Retries += o.Retries
		if row.ReceivedAt.IsZero() || o.ReceivedAt.Before(row.ReceivedAt) {
			row.ReceivedAt = o.ReceivedAt
		}

		// 补交另一侧时可补齐缺失别名。已有身份、协议或同一修订的内容相互矛盾时不采信任一侧。
		if !agree(&row.ConnectionID, t.ConnectionID) || !agree(&row.StreamID, t.StreamID) ||
			!agree(&row.BusinessID, t.BusinessID) || !agree(&row.ServiceID, t.ServiceID) ||
			!agree(&row.Protocol, t.Protocol) || !agree(&row.Direction, t.Direction) || !agree(&attempt, t.AttemptID) {
			conflict = true
		}
		if hasRequest {
			if request != nil && !reflect.DeepEqual(request, t.Request) {
				conflict = true
			}
			request = t.Request
		}
		if hasResponse {
			if response != nil && !reflect.DeepEqual(response, t.Response) {
				conflict = true
			}
			response = t.Response
		}
	}
	// 同一事务的两侧必须来自相同的观察方式，禁止混用交付时间和业务计量。
	if request != nil && response != nil {
		if (request.Metadata == nil) != (response.Metadata == nil) {
			conflict = true
		} else if meta := response.Metadata; meta != nil && (meta.Transport != request.Metadata.Transport ||
			meta.RequestMethod != "" && request.Method != "" && meta.RequestMethod != request.Method) {
			conflict = true
		}
	}
	if conflict {
		row.ConnectionID, row.StreamID, row.BusinessID, row.ServiceID, row.Protocol, row.Direction = "", "", "", "", "", "unknown"
		row.State, row.Match, row.Reason = "conflict", "conflict", "source_conflict"
		return row, "", true, nil
	}
	if request != nil {
		row.Method, row.Template = request.Method, request.Template
		row.RequestAt, row.RequestBytes = copyValue(request.At), copyValue(request.Bytes)
		row.RequestMetadata = copyMetadata(request.Metadata)
	}
	if response != nil {
		row.Status = response.Status
		row.ResponseAt, row.ResponseBytes = copyValue(response.At), copyValue(response.Bytes)
		row.ResponseMetadata = copyMetadata(response.Metadata)
	}
	switch {
	case row.NativeID == "" && row.StreamID == "":
		row.State, row.Match, row.Reason = "unidentified", "unknown", "identity_unknown"
		return row, "", true, nil
	case request == nil:
		row.State = "response_only"
	case response == nil:
		row.State = "request_only"
	case row.RequestAt != nil && row.ResponseAt != nil && row.ResponseAt.Before(*row.RequestAt):
		row.State, row.Match, row.Reason = "conflict", "conflict", "time_reversed"
		return row, "", true, nil
	default:
		row.State = "complete"
		if row.RequestAt != nil && row.ResponseAt != nil {
			ms := float64(row.ResponseAt.Sub(*row.RequestAt)) / float64(time.Millisecond)
			row.DurationMS = &ms
		}
	}
	// 此时只能确认来源自己的事务。只有经授权的多点关联才会让其他观察共享调用号。
	row.CallID = key("call", id)
	row.Match, row.Reason = "single", "single_observation"
	if row.RequestAt == nil {
		row.Match, row.Reason = "unknown", "time_unknown"
	}
	return row, attempt, true, nil
}

// copyMetadata 分离来源缓冲区和已发布版本中的可选线上正文长度。
func copyMetadata(src *SideMetadata) *SideMetadata {
	result := copyValue(src)
	if result != nil {
		result.WireBodyBytes = copyValue(result.WireBodyBytes)
	}
	return result
}

// agree 将非空别名补入尚未确定的字段。若与已知值不一致，调用者须放弃基于这份信息的判断。
func agree(dst *string, v string) bool {
	if *dst == "" {
		*dst = v
	}
	return v == "" || v == *dst
}
