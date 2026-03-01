import ctypes
import ipaddress
import logging
import os
import pyverbs
import socket
import struct
import sys
import threading
import time

from pyverbs.device import rdma_get_devices
from pyverbs.enums import *


PORT = 12345
BUFFER_SIZE = 60816028


class QpConnectionData(ctypes.BigEndianStructure):
    _pack_ = 1
    _fields_ = [
        ('qp_num', ctypes.c_uint32),
        ('rkey',   ctypes.c_uint32),
        ('addr',   ctypes.c_uint64),
        ('gid',    ctypes.c_ubyte * 16)
    ]


callback = None
keep_polling: bool = True
def poll_cq(cq: pyverbs.cq.CQ, mr: pyverbs.mr.MR) -> None:
    global keep_polling

    while keep_polling:
        wc_num, wc_list = cq.poll(num_entries=1)
        if wc_num > 0:
            for wc in wc_list:
                logging.info(f"CQE: wr_id={wc.wr_id}, status={wc.status}")
                if wc.wr_id == 0xdead:
                    if callback is not None:
                        callback(mr.read(length=BUFFER_SIZE, offset=0))
                    keep_polling = False


def recvn(sock: socket.socket, n: int) -> bytes:
    data = b''

    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    
    return data


# The SoftRoCE interface name is passed as argument
# The PORT constant is the TCP port where the server is listening
def read_weights(iface: str) -> None:
    import pyverbs.device
    import pyverbs.pd
    import pyverbs.mr
    import pyverbs.cq
    import pyverbs.qp
    import pyverbs.wr
    import pyverbs.addr
    import ipaddress
    import logging 
    
    # 强制让隐藏的 info 日志全部显示
    logging.getLogger().setLevel(logging.INFO)

    devices_list = pyverbs.device.rdma_get_devices()
    found = False
    for device in devices_list:
        device_name_str = device.name.decode('utf-8')
        if device_name_str == iface:
            found = True
            break
    if not found:
        raise Exception(f"Interface {iface} not found.")

    # 1. 初始化 Context 和 PD
    ctx = pyverbs.device.Context(name=device_name_str)
    pd = pyverbs.pd.PD(ctx)

    # 2. 注册本地内存区域 (MR)
    mr_access = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ
    mr = pyverbs.mr.MR(pd, BUFFER_SIZE, mr_access)

    # 3. 创建 CQ 和 QP
    cq = pyverbs.cq.CQ(ctx, 10, None, None, 0)
    
    qp_init_attr = pyverbs.qp.QPInitAttr(
        qp_type=IBV_QPT_RC,
        scq=cq, rcq=cq,
        cap=pyverbs.qp.QPCap(max_send_wr=10, max_recv_wr=10, max_send_sge=1, max_recv_sge=1)
    )
    qp = pyverbs.qp.QP(pd, qp_init_attr)

    # 4. 驱动 QP 状态机进入 INIT 阶段
    init_attr = pyverbs.qp.QPAttr(qp_state=IBV_QPS_INIT, port_num=1)
    init_attr.pkey_index = 0
    init_attr.qp_access_flags = mr_access
    qp.modify(init_attr, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS)

    # 5. 获取本地 GID，并通过 TCP 连接与 llama_weights (3.0.0.1) 交换元数据
    # 参考代码明确指出 index 1 就是 RoCEv2 的 GID
    local_gid = ctx.query_gid(port_num=1, index=1)
    byte_gid = ipaddress.ip_address(local_gid.gid).packed

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect(('3.0.0.1', PORT))
    
    local_data = QpConnectionData()
    local_data.qp_num = qp.qp_num
    local_data.rkey = mr.rkey
    local_data.addr = mr.buf
    local_data.gid[:] = byte_gid
    sock.sendall(bytes(local_data))
    
    remote_bytes = recvn(sock, ctypes.sizeof(QpConnectionData))
    remote_data = QpConnectionData.from_buffer_copy(remote_bytes)

    # 6. 驱动 QP 状态机进入 RTR 阶段 (Ready to Receive)
    rtr_attr = pyverbs.qp.QPAttr(qp_state=IBV_QPS_RTR, path_mtu=IBV_MTU_1024)
    rtr_attr.dest_qp_num = remote_data.qp_num
    rtr_attr.rq_psn = 0
    rtr_attr.max_dest_rd_atomic = 1
    rtr_attr.min_rnr_timer = 12

    # 使用参考代码中的标准解析与对象创建方式
    remote_gid_str = ipaddress.ip_address(bytes(remote_data.gid)).exploded
    gr = pyverbs.addr.GlobalRoute(
        dgid=pyverbs.addr.GID(val=remote_gid_str),
        sgid_index=1
    )
    # 注意这里变成了 gr=gr，而不是以前报错的 grh
    ah_attr = pyverbs.addr.AHAttr(gr=gr, is_global=1, port_num=1)
    rtr_attr.ah_attr = ah_attr

    qp.modify(rtr_attr, IBV_QP_STATE | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN | IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER | IBV_QP_AV)

    # 7. 驱动 QP 状态机进入 RTS 阶段 (Ready to Send)
    rts_attr = pyverbs.qp.QPAttr(qp_state=IBV_QPS_RTS)
    rts_attr.sq_psn = 0
    rts_attr.timeout = 14
    rts_attr.retry_cnt = 7
    rts_attr.rnr_retry = 7
    rts_attr.max_rd_atomic = 1
    qp.modify(rts_attr, IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN | IBV_QP_MAX_QP_RD_ATOMIC)

    # 8. 启动完成队列 (CQ) 的后台轮询线程
    global keep_polling
    keep_polling = True
    t = threading.Thread(target=poll_cq, args=(cq, mr))
    t.start()

    # 9. 发送 RDMA READ 工作请求
    sge = pyverbs.wr.SGE(addr=mr.buf, length=BUFFER_SIZE, lkey=mr.lkey)
    
    # 核心修复：添加 send_flags=IBV_SEND_SIGNALED，强制网卡在完成时生成 CQE 信号
    wr = pyverbs.wr.SendWR(
        opcode=IBV_WR_RDMA_READ, 
        wr_id=0xdead, 
        num_sge=1, 
        sg=[sge], 
        send_flags=IBV_SEND_SIGNALED
    )
    
    wr.set_wr_rdma(rkey=remote_data.rkey, addr=remote_data.addr)
    qp.post_send(wr)

    # 10. 阻塞等待轮询线程提取权重
    t.join()
    print("====== RDMA READ 完美结束，权重已加载！======", flush=True)
