#define ROUTE_CHAIN_TEST

#include "route-chain.c"

#include <cmocka.h>
#include <sys/socket.h>

static struct ip_blk test_blocks[2];

static int setup(void** state) {
    (void) state;

    memset(test_blocks, 0, sizeof(test_blocks));

    test_blocks[0].af         = AF_INET;
    test_blocks[0].prefix_len = 29;
    assert_int_equal(inet_pton(AF_INET, "10.99.0.1", &test_blocks[0].addr_v4), 1);

    test_blocks[1].af         = AF_INET6;
    test_blocks[1].prefix_len = 120;
    assert_int_equal(inet_pton(AF_INET6, "fd00:1234::1", &test_blocks[1].addr_v6), 1);

    ip_blks     = test_blocks;
    ip_blks_len = 2;

    return 0;
}

static int teardown(void** state) {
    (void) state;

    ip_blks     = NULL;
    ip_blks_len = 0;

    return 0;
}

static uint32_t make_ipv4_packet(struct pkt* pkt, const char* src, const char* dst, uint8_t ttl, uint8_t protocol,
                                 uint8_t icmp_type) {
    memset(pkt, 0, sizeof(*pkt));

    pkt->ipv4_hdr.version  = 4;
    pkt->ipv4_hdr.ihl      = 5;
    pkt->ipv4_hdr.ttl      = ttl;
    pkt->ipv4_hdr.protocol = protocol;

    assert_int_equal(inet_pton(AF_INET, src, &pkt->ipv4_hdr.saddr), 1);
    assert_int_equal(inet_pton(AF_INET, dst, &pkt->ipv4_hdr.daddr), 1);

    if (protocol == IPPROTO_ICMP) {
        pkt->icmp_hdr.type = icmp_type;
        return sizeof(struct iphdr) + sizeof(struct icmphdr);
    }

    return sizeof(struct iphdr);
}

static uint32_t make_ipv6_packet(struct pkt* pkt, const char* src, const char* dst, uint8_t hlim, uint8_t next_header,
                                 uint8_t icmp_type) {
    memset(pkt, 0, sizeof(*pkt));

    pkt->ipv6_hdr.ip6_flow = htonl(6u << 28);
    pkt->ipv6_hdr.ip6_plen = htons(8);
    pkt->ipv6_hdr.ip6_nxt  = next_header;
    pkt->ipv6_hdr.ip6_hlim = hlim;

    assert_int_equal(inet_pton(AF_INET6, src, &pkt->ipv6_hdr.ip6_src), 1);
    assert_int_equal(inet_pton(AF_INET6, dst, &pkt->ipv6_hdr.ip6_dst), 1);

    if (next_header == IPPROTO_ICMPV6) {
        pkt->icmp6_hdr.type = icmp_type;
        return sizeof(struct ip6_hdr) + sizeof(struct icmphdr);
    }

    return sizeof(struct ip6_hdr);
}

static void assert_no_reply(struct pkt* pkt, uint32_t pkt_len) {
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds), 0);

    handle_pkt(pkt, pkt_len, fds[0]);

    struct pollfd pfd = { .fd = fds[1], .events = POLLIN };
    assert_int_equal(poll(&pfd, 1, 0), 0);

    close(fds[0]);
    close(fds[1]);
}

static ssize_t get_reply(struct pkt* pkt, uint32_t pkt_len, uint8_t* reply, size_t reply_size) {
    int fds[2];
    assert_int_equal(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds), 0);

    handle_pkt(pkt, pkt_len, fds[0]);

    struct pollfd pfd = { .fd = fds[1], .events = POLLIN };
    assert_int_equal(poll(&pfd, 1, 0), 1);

    ssize_t reply_len = recv(fds[1], reply, reply_size, 0);

    close(fds[0]);
    close(fds[1]);

    return reply_len;
}

static void assert_addr_equal(int af, const char* expected, const void* actual) {
    uint8_t expected_addr[IPV6_ADDR_LEN];
    memset(expected_addr, 0, sizeof(expected_addr));
    assert_int_equal(inet_pton(af, expected, expected_addr), 1);
    assert_int_equal(memcmp(expected_addr, actual, af == AF_INET ? IPV4_ADDR_LEN : IPV6_ADDR_LEN), 0);
}

static void test_ipv4_drop_source_inside_block(void** state) {
    (void) state;

    struct pkt pkt;
    uint32_t   pkt_len = make_ipv4_packet(&pkt, "10.99.0.3", "10.99.0.2", 64, IPPROTO_ICMP, ICMP_ECHO);

    assert_no_reply(&pkt, pkt_len);
}

static void test_ipv6_drop_source_inside_block(void** state) {
    (void) state;

    struct pkt pkt;
    uint32_t pkt_len = make_ipv6_packet(&pkt, "fd00:1234::50", "fd00:1234::10", 64, IPPROTO_ICMPV6, ICMP6_ECHO_REQUEST);

    assert_no_reply(&pkt, pkt_len);
}

static void test_ipv4_allow_interface_source_ping(void** state) {
    (void) state;

    struct pkt pkt;
    uint32_t   pkt_len = make_ipv4_packet(&pkt, "10.99.0.1", "10.99.0.2", 64, IPPROTO_ICMP, ICMP_ECHO);

    uint8_t reply[PKT_MAX_LEN];
    ssize_t reply_len = get_reply(&pkt, pkt_len, reply, sizeof(reply));
    assert_int_equal(reply_len, pkt_len);

    struct iphdr* ip = (struct iphdr*) reply;
    assert_int_equal(ip->ttl, REPLY_TTL);
    assert_int_equal(ip->protocol, IPPROTO_ICMP);
    assert_addr_equal(AF_INET, "10.99.0.2", &ip->saddr);
    assert_addr_equal(AF_INET, "10.99.0.1", &ip->daddr);

    struct icmphdr* icmp = (struct icmphdr*) (reply + sizeof(struct iphdr));
    assert_int_equal(icmp->type, ICMP_ECHOREPLY);
}

static void test_ipv6_allow_interface_source_ping(void** state) {
    (void) state;

    struct pkt pkt;
    uint32_t pkt_len = make_ipv6_packet(&pkt, "fd00:1234::1", "fd00:1234::10", 64, IPPROTO_ICMPV6, ICMP6_ECHO_REQUEST);

    uint8_t reply[PKT_MAX_LEN];
    ssize_t reply_len = get_reply(&pkt, pkt_len, reply, sizeof(reply));
    assert_int_equal(reply_len, pkt_len);

    struct ip6_hdr* ip6 = (struct ip6_hdr*) reply;
    assert_int_equal(ip6->ip6_nxt, IPPROTO_ICMPV6);
    assert_int_equal(ip6->ip6_hlim, REPLY_TTL);
    assert_addr_equal(AF_INET6, "fd00:1234::10", &ip6->ip6_src);
    assert_addr_equal(AF_INET6, "fd00:1234::1", &ip6->ip6_dst);

    struct icmphdr* icmp = (struct icmphdr*) (reply + sizeof(struct ip6_hdr));
    assert_int_equal(icmp->type, ICMP6_ECHO_REPLY);
}

static void test_ipv4_unreachable_external_source(void** state) {
    (void) state;

    struct pkt pkt;
    uint32_t   pkt_len = make_ipv4_packet(&pkt, "198.51.100.1", "10.99.0.2", 64, IPPROTO_UDP, 0);

    uint8_t reply[PKT_MAX_LEN];
    ssize_t reply_len = get_reply(&pkt, pkt_len, reply, sizeof(reply));
    assert_int_equal(reply_len, 56);

    struct iphdr* ip = (struct iphdr*) reply;
    assert_int_equal(ip->ttl, REPLY_TTL);
    assert_int_equal(ip->protocol, IPPROTO_ICMP);
    assert_int_equal(ip->ihl, 5);
    assert_addr_equal(AF_INET, "10.99.0.2", &ip->saddr);
    assert_addr_equal(AF_INET, "198.51.100.1", &ip->daddr);

    struct icmphdr* icmp = (struct icmphdr*) (reply + sizeof(struct iphdr));
    assert_int_equal(icmp->type, ICMP_DEST_UNREACH);
    assert_int_equal(icmp->code, ICMP_PORT_UNREACH);
}

static void test_ipv6_unreachable_external_source(void** state) {
    (void) state;

    struct pkt pkt;
    uint32_t   pkt_len = make_ipv6_packet(&pkt, "fd00:9999::1", "fd00:1234::10", 64, IPPROTO_UDP, 0);

    uint8_t reply[PKT_MAX_LEN];
    ssize_t reply_len = get_reply(&pkt, pkt_len, reply, sizeof(reply));
    assert_int_equal(reply_len, 96);

    struct ip6_hdr* ip6 = (struct ip6_hdr*) reply;
    assert_int_equal(ip6->ip6_nxt, IPPROTO_ICMPV6);
    assert_int_equal(ip6->ip6_hlim, REPLY_TTL);
    assert_addr_equal(AF_INET6, "fd00:1234::10", &ip6->ip6_src);
    assert_addr_equal(AF_INET6, "fd00:9999::1", &ip6->ip6_dst);

    struct icmphdr* icmp = (struct icmphdr*) (reply + sizeof(struct ip6_hdr));
    assert_int_equal(icmp->type, ICMP6_DST_UNREACH);
    assert_int_equal(icmp->code, ICMP6_DST_UNREACH_NOPORT);
}

static void test_ipv4_ttl_exceeded_external_source(void** state) {
    (void) state;

    struct pkt pkt;
    uint32_t   pkt_len = make_ipv4_packet(&pkt, "198.51.100.1", "10.99.0.3", 1, IPPROTO_UDP, 0);

    uint8_t reply[PKT_MAX_LEN];
    ssize_t reply_len = get_reply(&pkt, pkt_len, reply, sizeof(reply));
    assert_int_equal(reply_len, 56);

    struct iphdr* ip = (struct iphdr*) reply;
    assert_int_equal(ip->ttl, REPLY_TTL);
    assert_int_equal(ip->protocol, IPPROTO_ICMP);
    assert_addr_equal(AF_INET, "10.99.0.2", &ip->saddr);
    assert_addr_equal(AF_INET, "198.51.100.1", &ip->daddr);

    struct icmphdr* icmp = (struct icmphdr*) (reply + sizeof(struct iphdr));
    assert_int_equal(icmp->type, ICMP_TIME_EXCEEDED);
    assert_int_equal(icmp->code, 0);
}

static void test_ipv6_ttl_exceeded_external_source(void** state) {
    (void) state;

    struct pkt pkt;
    uint32_t   pkt_len = make_ipv6_packet(&pkt, "fd00:9999::1", "fd00:1234::10", 1, IPPROTO_UDP, 0);

    uint8_t reply[PKT_MAX_LEN];
    ssize_t reply_len = get_reply(&pkt, pkt_len, reply, sizeof(reply));
    assert_int_equal(reply_len, 96);

    struct ip6_hdr* ip6 = (struct ip6_hdr*) reply;
    assert_int_equal(ip6->ip6_nxt, IPPROTO_ICMPV6);
    assert_int_equal(ip6->ip6_hlim, REPLY_TTL);
    assert_addr_equal(AF_INET6, "fd00:1234::2", &ip6->ip6_src);
    assert_addr_equal(AF_INET6, "fd00:9999::1", &ip6->ip6_dst);

    struct icmphdr* icmp = (struct icmphdr*) (reply + sizeof(struct ip6_hdr));
    assert_int_equal(icmp->type, ICMP6_TIME_EXCEEDED);
    assert_int_equal(icmp->code, 0);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_ipv4_drop_source_inside_block, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv6_drop_source_inside_block, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv4_allow_interface_source_ping, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv6_allow_interface_source_ping, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv4_unreachable_external_source, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv6_unreachable_external_source, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv4_ttl_exceeded_external_source, setup, teardown),
        cmocka_unit_test_setup_teardown(test_ipv6_ttl_exceeded_external_source, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
