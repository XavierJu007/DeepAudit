package services

import (
	"bytes"
	"text/template"

	"gopkg.in/yaml.v3"
)

func RenderInvoiceTemplate(tpl string, data any) (string, error) {
	t, err := template.New("invoice").Parse(tpl)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func DecodeShopConfig(raw []byte) (map[string]any, error) {
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}
