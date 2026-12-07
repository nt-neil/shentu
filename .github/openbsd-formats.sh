#!/bin/sh
# OpenBSD O1: the output of every command the collector will read, as
# root and as an ordinary user, into formats/ (run by openbsd.yml in a
# throwaway VM; never on anyone's machine).
set -x
O=formats
mkdir -p "$O"
cap() { n="$1"; shift; { echo "\$ $*"; "$@" < /dev/null; echo "exit=$?"; } > "$O/$n.txt" 2>&1; }
hostname shentu-ci
useradd -m shentuprobe
# listeners: a name with a space, IPv4 and IPv6, TCP and UDP
cp /usr/bin/nc "/tmp/my daemon"
"/tmp/my daemon" -d -l 4446 < /dev/null > /dev/null 2>&1 &
"/tmp/my daemon" -d -6 -l 4447 < /dev/null > /dev/null 2>&1 &
"/tmp/my daemon" -d -u -l 4448 < /dev/null > /dev/null 2>&1 &
sleep 1
logger -p auth.info -t 'sshd[4242]' 'Failed password for invalid user nosuch from 203.0.113.9 port 50000 ssh2'
sleep 1
cap uname uname -a
cap sysctl /sbin/sysctl kern.osrelease kern.version hw.physmem hw.usermem vm.loadavg kern.boottime
cap sysctl-n /sbin/sysctl -n kern.osrelease hw.physmem vm.loadavg
cap ps /bin/ps -axww -o pid=,ppid=,uid=,user=,etime=,comm=
cap ps-sep /bin/ps -axww -o pid= -o ppid= -o uid= -o user= -o etime= -o comm=
cap ps-args /bin/ps -axww -o pid=,args=
cap fstat-n /usr/bin/fstat -n
cap fstat /usr/bin/fstat
cap netstat-inet /usr/bin/netstat -an -f inet
cap netstat-inet6 /usr/bin/netstat -an -f inet6
cap pkg_info-q /usr/sbin/pkg_info -q
cap pkg_info /usr/sbin/pkg_info
cap sshd-T /usr/sbin/sshd -T
cap sshd_config cat /etc/ssh/sshd_config
# sshd's built-in defaults: the image changed sshd_config (root login,
# empty passwords), so ask sshd with an empty file and keep the stock file
: > /tmp/empty_sshd_config
cap sshd-T-empty /usr/sbin/sshd -T -f /tmp/empty_sshd_config
cap sshd_config-stock sh -c "mkdir -p /tmp/stock && tar -xzf /var/sysmerge/etc.tgz -C /tmp/stock ./etc/ssh/sshd_config && cat /tmp/stock/etc/ssh/sshd_config"
# Does keyboard-interactive take a password (BSD Auth) with
# PasswordAuthentication no? Logged in with a throwaway password made here.
pw="probe-$(date +%s)-$$"
usermod -p "$(echo "$pw" | encrypt)" shentuprobe
printf '#!/bin/sh\necho "%s"\n' "$pw" > /tmp/askpass && chmod 700 /tmp/askpass
tryssh() { # name, PasswordAuthentication, KbdInteractiveAuthentication, method
  /usr/sbin/sshd -f /tmp/empty_sshd_config -o Port=2222 -o PidFile=/tmp/sshd2222.pid -o PasswordAuthentication="$2" -o KbdInteractiveAuthentication="$3"
  sleep 1
  cap "$1" env SSH_ASKPASS=/tmp/askpass SSH_ASKPASS_REQUIRE=force DISPLAY=:0 ssh -v -p 2222 -o BatchMode=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o PreferredAuthentications="$4" shentuprobe@127.0.0.1 id
  kill "$(cat /tmp/sshd2222.pid)"
  sleep 1
}
cap pw-set sh -c 'grep "^shentuprobe:" /etc/master.passwd | cut -d: -f2 | wc -c'
tryssh ssh-pw-control yes no password
tryssh ssh-kbd-yes no yes keyboard-interactive
tryssh ssh-kbd-no no no keyboard-interactive,password
cap authlog-ssh tail -30 /var/log/authlog
rm -f /tmp/askpass
cap passwd cat /etc/passwd
cap group cat /etc/group
cap logs ls -l /var/log
cap authlog tail -20 /var/log/authlog
cap syslog.conf cat /etc/syslog.conf
cap newsyslog.conf cat /etc/newsyslog.conf
# what an ordinary user sees
cap user-ps su -m shentuprobe -c '/bin/ps -axww -o pid=,ppid=,uid=,user=,etime=,comm=' < /dev/null
cap user-fstat-n su -m shentuprobe -c '/usr/bin/fstat -n' < /dev/null
cap user-authlog su -m shentuprobe -c 'cat /var/log/authlog' < /dev/null
chmod -R a+rX "$O"
exit 0
