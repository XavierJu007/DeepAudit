package com.acme.pricing.eval;

import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.stereotype.Component;

@Component
public class SpelRuleEvaluator {
    private final ExpressionParser parser = new SpelExpressionParser();

    public String evaluate(String expression, String tier) {
        StandardEvaluationContext context = new StandardEvaluationContext();
        context.setVariable("tier", tier);
        Expression compiled = parser.parseExpression(expression);
        Object value = compiled.getValue(context);
        return value == null ? "" : String.valueOf(value);
    }
}
