package analytics

// Dependencies 列出同一企业、域和规则内可能改变彼此判断的身份摘要。只接收已获准的单份观察。
// 首项始终是原始对象编号。共享编号只意味着重算时不能拆开，不代表已有足够证据合并调用或告警。
func Dependencies(rule Rule, o Observation) []string {
	keys := []string{ObjectKey(o)}
	if t := o.Transaction; t != nil {
		if t.AttemptID != "" {
			keys = append(keys, key("attempt", trustedScope(rule, o.Source, o.Sensor), t.AttemptID))
		}
		// 即便来源提供了不同的原生号，同一连接内复用流号仍会使两笔计量一起失效。
		if t.StreamID != "" && t.NativeID != "" {
			keys = append(keys, transactionKey(o.Source, o.Epoch, o.Sensor, "", t.ConnectionID, t.StreamID, ""))
		}
		if t.ConnectionID != "" {
			for _, grant := range rule.Mappers {
				if grant.Kind == "connection" || grant.Kind == "listener" {
					keys = append(keys, key("connection", o.Source, o.Epoch, o.Sensor, t.ConnectionID))
					break
				}
			}
		}
		return keys
	}
	if a := o.Alert; a != nil {
		if a.NativeID != "" && a.Confidence == "verified" {
			if a.TransactionID != "" {
				keys = append(keys, transactionKey(o.Source, o.Epoch, o.Sensor, a.TransactionID, "", "", ""))
			}
			// 窗口以可用的第一条告警为起点，迟到件可能改变后续多个窗口的边界。
			if a.ObservedAt != nil && a.Direction != "unknown" && a.ObjectID != "" {
				keys = append(keys, key("correlation", a.ObjectID, a.BusinessID, a.Direction))
			}
		}
		return keys
	}

	// 显式映射共享整版引用数和字节上限。所有签发者与两端事务一并重算，避免一部分映射越限后另一部分仍生效。
	keys = append(keys, key("mapping-budget"))
	for _, e := range []*Endpoint{&o.Mapping.From, o.Mapping.To} {
		if e == nil {
			continue
		}
		if o.Mapping.Kind == "request" {
			keys = append(keys, transactionKey(e.Source, e.Epoch, e.Sensor, e.NativeID, e.ConnectionID, e.StreamID, ""))
		} else {
			keys = append(keys, key("connection", e.Source, e.Epoch, e.Sensor, e.ConnectionID))
		}
	}
	return keys
}
