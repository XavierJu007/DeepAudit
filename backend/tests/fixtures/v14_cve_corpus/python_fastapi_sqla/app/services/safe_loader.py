import yaml


def parse_safe_yaml(raw: str):
    return yaml.safe_load(raw)
