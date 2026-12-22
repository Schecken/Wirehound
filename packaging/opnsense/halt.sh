#!/bin/sh
/usr/local/etc/rc.d/wirehound stop || logger -t wirehound "Monitor shutdown failed"
exit 0
