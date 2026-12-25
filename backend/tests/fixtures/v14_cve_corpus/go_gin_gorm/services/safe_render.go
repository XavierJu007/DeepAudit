package services

import (
	"bytes"
	"html/template"
)

func RenderSafePage(tpl string, data any) (string, error) {
	t, err := template.New("page").Parse(tpl)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}
