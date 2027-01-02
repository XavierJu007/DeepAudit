package com.acme.pricing.service;

public interface PricingRuleService {
    String evaluateTierRule(String expression, String tier);
}
