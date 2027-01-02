package com.acme.pricing.controller;

import com.acme.pricing.service.PricingRuleService;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/pricing")
public class PricingRuleController {
    private final PricingRuleService pricingRuleService;

    public PricingRuleController(PricingRuleService pricingRuleService) {
        this.pricingRuleService = pricingRuleService;
    }

    @PostMapping("/preview")
    public String previewRule(
            @RequestParam("expression") String expression,
            @RequestParam(value = "tier", defaultValue = "standard") String tier) {
        return pricingRuleService.evaluateTierRule(expression, tier);
    }
}
