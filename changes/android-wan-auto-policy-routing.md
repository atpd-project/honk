Fixed

- `wan_interface: auto` resolves on Android and other policy-routed hosts whose main table has no IPv4 default route, by following the IPv4 policy rules to the active network's table, and re-plans when a Wi-Fi/cellular switch changes only a rule.
