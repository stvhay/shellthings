docker_get_pid() { 
    PID=$(docker inspect -f '{{.State.Pid}}' $1)
    if [ -z "$PID" ]; then
        return 1
    else 
        echo $PID
    fi
}

docker_get_netns() {
    PID=$(docker_get_pid $1)
    if [ $? -ne 0 ]; then
        >&2 echo "Error: PID not found."
	return 1
    else
        ln -sfTv /proc/$PID/ns/net /var/run/netns/$1
    fi
}

docker_setup_wg() {
    docker_get_netns $1
    ip link add wg0 type wireguard
    ip link set wg0 netns $1

    ip netns exec $1 wg set wg0 \
        private-key /etc/wireguard/privatekey \
        peer <public_key> \
        endpoint x.x.x.x:51820 \
        allowed-ips 10.250.0.0/24,0.0.0.0/0
    ip netns exec $1 ip addr add 10.250.0.6/24 dev wg0
    ip netns exec $1 ip link set mtu 1420 up dev wg0
    ip netns exec $1 ip route del default
    ip netns exec $1 ip route add default dev wg0
}
