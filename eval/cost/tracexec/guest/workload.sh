#!/bin/sh
# fixed, sequential workload (no pipes, no background jobs) so that the event order is deterministic
/bin/true
/bin/echo hello world
/bin/ls /tmp >/dev/null
/bin/cat /etc/hostname >/dev/null
/usr/bin/env FOO=bar /bin/echo with-env
/bin/sh -c '/bin/echo nested; /bin/true'
cd /var && /bin/pwd >/dev/null
/bin/echo "arg with spaces" "another one" '' x
/bin/echo $(seq 1 300) >/dev/null
/usr/bin/env A1=1 A2=2 A3=3 A4=4 A5=5 A6=6 A7=7 A8=8 /bin/true
exec 3</etc/hostname 4>/dev/null
/bin/true
/bin/ls -l /proc/self/fd >/dev/null
exec 3<&- 4>&-
/bin/sh -c 'exit 3'
/bin/false
cd /usr/share && /bin/echo relative-cwd
/bin/true
# execveat (native), execveat with an empty path on an fd, execveat relative to a directory fd, and the 32-bit compat entry points
H=${0%/*/*}   # cost/tracexec, from the absolute path of this script (guest/workload.sh); no command is run here, so the event stream is unchanged; $HOME is root's under sudo
$H/xhelper64 at /bin/true
$H/xhelper64 at /bin/echo via-execveat
$H/xhelper64 fd /bin/echo via-fexecve
$H/xhelper64 rel /bin echo via-dirfd
$H/xhelper64 ex /bin/echo via-execve
$H/xhelper32 e /bin/true
$H/xhelper32 a /bin/true
$H/xhelper32 a /bin/echo compat-execveat
