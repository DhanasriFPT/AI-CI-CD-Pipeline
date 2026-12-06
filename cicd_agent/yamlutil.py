"""YAML helpers: strict loading (duplicate keys rejected, 'on' kept as a string) and stable dumping."""

from __future__ import annotations

import re

import yaml


class DuplicateKeyError(yaml.YAMLError):
    pass


class StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate keys and does not coerce on/off/yes/no to booleans."""


# YAML 1.2-style booleans only (GitHub's parser treats `on:` as the string "on").
StrictLoader.yaml_implicit_resolvers = {k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:bool"]
                                        for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()}
StrictLoader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
                                   list("tTfF"))


def _construct_mapping(loader: StrictLoader, node: yaml.MappingNode, deep: bool = False):
    # Look for duplicates among the keys written in this mapping, before merge keys (`<<: *base`) are
    # expanded: a key that overrides a merged one is valid YAML, not a duplicate.
    seen: dict = {}
    for key_node, _ in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            continue
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise DuplicateKeyError(f"Duplicate key '{key}' at line {key_node.start_mark.line + 1} "
                                    f"(first defined at line {seen[key] + 1})")
        seen[key] = key_node.start_mark.line
    loader.flatten_mapping(node)
    return loader.construct_mapping(node, deep=deep)


StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


class Reference(list):
    """GitLab `!reference [job, key]` tag, kept as a marker list."""


StrictLoader.add_constructor("!reference",
                             lambda loader, node: Reference(loader.construct_sequence(node, deep=True)))


def strict_load(text: str):
    return yaml.load(text, Loader=StrictLoader)  # noqa: S506 - StrictLoader derives from SafeLoader


class _Dumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):  # indent list items under keys
        return super().increase_indent(flow, False)

    def ignore_aliases(self, data):  # Azure Pipelines rejects anchors/aliases; repeat values instead
        return True


def _str_rep(dumper, data: str):
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


_Dumper.add_representer(str, _str_rep)


def dump(data) -> str:
    text = yaml.dump(data, Dumper=_Dumper, sort_keys=False, width=4096, allow_unicode=True, default_flow_style=False)
    return re.sub(r"^'on':", "on:", text, flags=re.M)
