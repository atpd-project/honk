Fixed

- Android clsact datapaths remove `honk_*` filters a crashed honk left behind before attaching, and rebind or shutdown deletes a filter at honk's handle only while it is still a `honk_*` filter; deletion failures are logged.
