package com.acme.pricing.service;

import com.acme.pricing.eval.SpelRuleEvaluator;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

@Component
public class RuleAuditDispatcher {
    private final SpelRuleEvaluator spelRuleEvaluator;

    @Autowired
    public RuleAuditDispatcher(SpelRuleEvaluator spelRuleEvaluator) {
        this.spelRuleEvaluator = spelRuleEvaluator;
    }

    public String dispatchEvaluation(String expression, String tier) {
        String candidate = expression == null ? "0" : expression.trim();
        return spelRuleEvaluator.evaluate(candidate, tier);
    }
}
