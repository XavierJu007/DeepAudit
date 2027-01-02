package com.acme.pricing.service;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

@Service
public class DefaultPricingRuleService implements PricingRuleService {
    private final RuleAuditDispatcher ruleAuditDispatcher;

    @Autowired
    public DefaultPricingRuleService(RuleAuditDispatcher ruleAuditDispatcher) {
        this.ruleAuditDispatcher = ruleAuditDispatcher;
    }

    @Override
    public String evaluateTierRule(String expression, String tier) {
        String normalizedTier = tier == null || tier.isBlank() ? "standard" : tier.trim();
        return ruleAuditDispatcher.dispatchEvaluation(expression, normalizedTier);
    }
}
