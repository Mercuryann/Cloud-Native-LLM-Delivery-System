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
    
    # Ensure INFO-level log messages are visible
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

    # 1. Initialize the RDMA Context and Protection Domain (PD)
    ctx = pyverbs.device.Context(name=device_name_str)
    pd = pyverbs.pd.PD(ctx)

    # 2. Register a local Memory Region (MR) with read/write access
    mr_access = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ
    mr = pyverbs.mr.MR(pd, BUFFER_SIZE, mr_access)

    # 3. Create the Completion Queue (CQ) and Queue Pair (QP)
    cq = pyverbs.cq.CQ(ctx, 10, None, None, 0)
    
    qp_init_attr = pyverbs.qp.QPInitAttr(
        qp_type=IBV_QPT_RC,
        scq=cq, rcq=cq,
        cap=pyverbs.qp.QPCap(max_send_wr=10, max_recv_wr=10, max_send_sge=1, max_recv_sge=1)
    )
    qp = pyverbs.qp.QP(pd, qp_init_attr)

    # 4. Transition the QP state machine to INIT
    init_attr = pyverbs.qp.QPAttr(qp_state=IBV_QPS_INIT, port_num=1)
    init_attr.pkey_index = 0
    init_attr.qp_access_flags = mr_access
    qp.modify(init_attr, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS)

    # 5. Retrieve the local GID (index 1 is the RoCEv2 GID) and exchange
    #    QP metadata with the llama_weights server (3.0.0.1) over TCP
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

    # 6. Transition the QP state machine to RTR (Ready to Receive)
    rtr_attr = pyverbs.qp.QPAttr(qp_state=IBV_QPS_RTR, path_mtu=IBV_MTU_1024)
    rtr_attr.dest_qp_num = remote_data.qp_num
    rtr_attr.rq_psn = 0
    rtr_attr.max_dest_rd_atomic = 1
    rtr_attr.min_rnr_timer = 12

    remote_gid_str = ipaddress.ip_address(bytes(remote_data.gid)).exploded
    gr = pyverbs.addr.GlobalRoute(
        dgid=pyverbs.addr.GID(val=remote_gid_str),
        sgid_index=1
    )
    ah_attr = pyverbs.addr.AHAttr(gr=gr, is_global=1, port_num=1)
    rtr_attr.ah_attr = ah_attr

    qp.modify(rtr_attr, IBV_QP_STATE | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN | IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER | IBV_QP_AV)

    # 7. Transition the QP state machine to RTS (Ready to Send)
    rts_attr = pyverbs.qp.QPAttr(qp_state=IBV_QPS_RTS)
    rts_attr.sq_psn = 0
    rts_attr.timeout = 14
    rts_attr.retry_cnt = 7
    rts_attr.rnr_retry = 7
    rts_attr.max_rd_atomic = 1
    qp.modify(rts_attr, IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN | IBV_QP_MAX_QP_RD_ATOMIC)

    # 8. Start a background thread to poll the Completion Queue (CQ)
    global keep_polling
    keep_polling = True
    t = threading.Thread(target=poll_cq, args=(cq, mr))
    t.start()

    # 9. Post an RDMA READ Work Request; IBV_SEND_SIGNALED ensures a CQE
    #    is generated upon completion so the polling thread can detect it
    sge = pyverbs.wr.SGE(addr=mr.buf, length=BUFFER_SIZE, lkey=mr.lkey)
    wr = pyverbs.wr.SendWR(
        opcode=IBV_WR_RDMA_READ,
        wr_id=0xdead,
        num_sge=1,
        sg=[sge],
        send_flags=IBV_SEND_SIGNALED
    )
    
    wr.set_wr_rdma(rkey=remote_data.rkey, addr=remote_data.addr)
    qp.post_send(wr)

    # 10. Block until the polling thread signals that the transfer is complete
    t.join()
    print("====== RDMA READ finished!======", flush=True)
