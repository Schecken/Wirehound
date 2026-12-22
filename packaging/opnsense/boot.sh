#!/bin/sh
# Explicit opt-in. A failed monitor must never interrupt firewall startup.
if [ -f /usr/local/etc/wirehound.enabled ] && [ -s /usr/local/etc/wirehound.lan ]; then
    /usr/local/etc/rc.d/wirehound start || logger -t wirehound "Monitor failed to start"
fi
exit 0
