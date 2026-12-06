"""
Blocker — 공격자로 판단된 IP를 실제로 네트워크 차단/해제하는 담당

[역할]
AttackDetector가 "이 IP 공격자야"라고 판단해서 요청하면, 실제로 리눅스
iptables 규칙을 걸어서 해당 IP의 트래픽을 막는다(block). 복구 조건이
충족되면 그 규칙을 풀어준다(unblock).

[품질 요구사항]
장애 발생 지점을 3초 이내에 복구해야 함 — unblock 판단 주기를 짤 때 염두에 둘 것.

[2026-12-06 수정 — 복구 로직 버그 수정]
기존 코드는 "차단한 지 3초가 지났는가"만 보고 무조건 차단을 풀었음.
공격이 iptables에 의해 막히면 AttackDetector 입장에선 패킷이 소켓에
더 이상 들어오지 않으니 "공격이 끝났다"고 착각하게 되고, 실제로는
공격이 계속되고 있어도 3초마다 차단→해제→재탐지→재차단이 무한 반복됐음.

고친 방식: iptables는 DROP된 패킷도 그 규칙의 pkts 카운터에 집계한다는
점을 이용해서, 차단 중인 IP의 DROP 규칙 카운터가 "최근에도 계속 올라가고
있는지"를 직접 확인한다. 카운터가 올라가는 동안은 공격이 진행 중인 것으로
보고 타이머를 계속 갱신하고, 카운터가 recover_seconds 동안 전혀 움직이지
않아야(= 공격이 진짜로 멈췄어야) 그제서야 차단을 해제한다.

[호출 관계]
- AttackDetector → block(ip)      (공격 탐지 시)
- Blocker.run()  → unblock(ip)    (해당 IP의 DROP 카운터가 recover_seconds 동안 그대로일 때)
- AttackDetector → is_blocked(ip) (지금 이 IP가 차단 중인지 확인할 때)

[필요한 메소드]
- block(ip)      : iptables로 해당 IP 차단 + 차단 목록에 기록
- unblock(ip)    : iptables 규칙 해제 + 차단 목록에서 제거
- is_blocked(ip) : 해당 IP가 지금 차단 중인지 True/False 반환
"""
import subprocess
import threading
import time

class Blocker:
    def __init__(self, state, storage, recover_seconds=3, check_interval=0.5):
        self.state = state
        self.storage = storage
        self.recover_seconds = recover_seconds
        self.check_interval = check_interval
        # ip -> {"last_seen": 마지막으로 공격 트래픽이 확인된 시각, "last_pkts": 그 시점의 누적 DROP 패킷 수}
        self.blocked = {}
        self.lock = threading.Lock()

    def _get_drop_packet_count(self, ip):
        """해당 ip를 대상으로 하는 INPUT DROP 규칙의 누적 패킷 수를 읽어온다.
        규칙이 없거나 찾지 못하면 None을 반환한다."""
        try:
            result = subprocess.run(
                ["iptables", "-L", "INPUT", "-n", "-v", "-x"],
                capture_output=True, text=True, check=False
            )
        except Exception:
            return None
        for line in result.stdout.splitlines():
            parts = line.split()
            # pkts bytes target prot opt in out source destination ...
            if len(parts) >= 8 and parts[2] == "DROP" and parts[7] == ip:
                try:
                    return int(parts[0])
                except ValueError:
                    return None
        return None

    def block(self, ip):
        with self.lock:
            if ip in self.blocked:
                return  # 이미 차단 중이면 규칙을 또 추가하지 않음 (중복 DROP 규칙 방지)
            result = subprocess.run(
                ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
                capture_output=True, text=True
            )
            if result.returncode != 0:
                # root 권한 없이 실행되는 등으로 iptables가 실패하면, 여기서
                # 멈춰야 한다. 예전 코드는 이 실패를 무시하고 "차단된 걸로"
                # 내부 상태만 기록해서, 실제로는 하나도 안 막혔는데 시스템은
                # 차단 중이라고 착각하는 버그가 있었다.
                print(f"[Blocker] iptables 차단 실패 (ip={ip}): {result.stderr.strip()}")
                return
            now = time.time()
            self.blocked[ip] = {"last_seen": now, "last_pkts": 0}

    def unblock(self, ip):
        with self.lock:
            if ip not in self.blocked:
                return
            subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])
            del self.blocked[ip]
        self.storage.insert_event("RECOVER", f"ip={ip} 차단 해제됨")
        self.state.markRecovery(ip)

    def is_blocked(self, ip):
        with self.lock:
            return ip in self.blocked

    def run(self):
        while True:
            now = time.time()
            with self.lock:
                ips = list(self.blocked.keys())

            # 1) 차단 중인 각 ip의 DROP 카운터를 확인해서, 여전히 공격이 들어오고 있으면 타이머 갱신
            for ip in ips:
                pkts = self._get_drop_packet_count(ip)
                with self.lock:
                    info = self.blocked.get(ip)
                    if info is None:
                        continue
                    if pkts is not None and pkts > info["last_pkts"]:
                        # DROP된 패킷 수가 늘었다 = 공격이 아직 계속되고 있다
                        info["last_pkts"] = pkts
                        info["last_seen"] = now

            # 2) 공격이 멈춘 지(= 카운터가 안 늘어난 지) recover_seconds가 지난 ip만 해제
            with self.lock:
                expired = [ip for ip, info in self.blocked.items()
                           if now - info["last_seen"] >= self.recover_seconds]
            for ip in expired:
                self.unblock(ip)

            time.sleep(self.check_interval)
