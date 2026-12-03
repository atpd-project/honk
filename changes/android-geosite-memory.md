Changed

- Geosite matching stores each selector's domains in one packed index, keys routing predicates by selector, and expands or decodes a selector once per build for traffic and DNS routing, which cuts honk-core memory with large geosite categories. Different selectors with identical contents no longer share one routing domain fact.
