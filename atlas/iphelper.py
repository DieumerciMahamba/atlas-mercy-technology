"""Read-only Windows IP Helper bindings for adapter and neighbour inventories."""
import ctypes as c
import os
import socket

U32=c.c_uint32;U64=c.c_uint64;PTR=c.c_void_p

class SockAddress(c.Structure):_fields_=[('pointer',PTR),('length',c.c_int)]
class Unicast(c.Structure):pass
Unicast._fields_=[('alignment',U64),('next',c.POINTER(Unicast)),('address',SockAddress),('prefix_origin',c.c_int),('suffix_origin',c.c_int),('dad',c.c_int),('valid',U32),('preferred',U32),('lease',U32),('prefix',c.c_ubyte)]
class Gateway(c.Structure):pass
Gateway._fields_=[('alignment',U64),('next',c.POINTER(Gateway)),('address',SockAddress)]
class Adapter(c.Structure):pass
Adapter._fields_=[('length',U32),('index',U32),('next',c.POINTER(Adapter)),('id',c.c_char_p),('unicast',c.POINTER(Unicast)),('anycast',PTR),('multicast',PTR),('dns',PTR),('suffix',c.c_wchar_p),('description',c.c_wchar_p),('name',c.c_wchar_p),('physical',c.c_ubyte*8),('physical_length',U32),('flags',U32),('mtu',U32),('kind',U32),('status',c.c_int),('ipv6index',U32),('zones',U32*16),('prefixes',PTR),('tx',U64),('rx',U64),('wins',PTR),('gateway',c.POINTER(Gateway)),('metric',U32),('ipv6metric',U32)]
class InetAddress(c.Union):_fields_=[('family',c.c_ushort),('raw',c.c_ubyte*28),('align',U32)]
class Neighbor(c.Structure):_fields_=[('address',InetAddress),('index',U32),('luid',U64),('physical',c.c_ubyte*32),('length',U32),('state',c.c_int),('flags',c.c_ubyte),('reachability',U32)]
class NeighborTable(c.Structure):_fields_=[('count',U32),('rows',Neighbor*1)]


def ipv4(address):
    if not address.pointer or address.length<8:return ''
    raw=c.string_at(address.pointer,8)
    return socket.inet_ntoa(raw[4:8]) if int.from_bytes(raw[:2],'little')==socket.AF_INET else ''


def read_adapters():
    if os.name!='nt':raise OSError('Windows requis pour IP Helper.')
    api=c.WinDLL('iphlpapi',use_last_error=True)
    api.GetAdaptersAddresses.argtypes=[U32,U32,PTR,PTR,c.POINTER(U32)];api.GetAdaptersAddresses.restype=U32
    size=U32(15000)
    for _ in range(4):
        if not 0<size.value<=4*1024**2:raise OSError('Inventaire réseau Windows trop volumineux.')
        buffer=c.create_string_buffer(size.value);code=api.GetAdaptersAddresses(socket.AF_INET,0x80|0x10|2|4|8,None,buffer,c.byref(size))
        if code==232:return {'items':[],'neighbors':[]}
        if code!=111:break
    if code:raise OSError(int(code),'Lecture des interfaces Windows indisponible.')
    pointer=c.cast(buffer,c.POINTER(Adapter));items=[];visited=set()
    while pointer:
        address=c.addressof(pointer.contents)
        if address in visited or len(visited)>1024:raise OSError('Liste des interfaces Windows incohérente.')
        visited.add(address);adapter=pointer.contents
        if adapter.length<c.sizeof(Adapter):raise OSError('Structure réseau Windows non prise en charge.')
        gateway=ipv4(adapter.gateway.contents.address) if adapter.gateway else ''
        unicast=adapter.unicast;seen=set()
        while unicast:
            address=c.addressof(unicast.contents)
            if address in seen or len(seen)>1024:break
            seen.add(address);value=unicast.contents;ip=ipv4(value.address)
            if ip and value.dad==4:items.append({'address':ip,'prefix':value.prefix,'name':adapter.name or 'Réseau local','index':adapter.index,'status':'Up' if adapter.status==1 else 'Down','gateway':gateway,'metric':adapter.metric,'description':adapter.description or '', 'virtual':adapter.kind in {23,131},'profile':'Unknown'})
            unicast=value.next
        pointer=adapter.next
    neighbors=[];table=PTR()
    api.GetIpNetTable2.argtypes=[c.c_ushort,c.POINTER(PTR)];api.GetIpNetTable2.restype=U32;api.FreeMibTable.argtypes=[PTR]
    if api.GetIpNetTable2(socket.AF_INET,c.byref(table))==0 and table:
        try:
            count=c.cast(table,c.POINTER(U32)).contents.value
            if count>100000:raise OSError('Cache voisin Windows trop volumineux.')
            rows=c.cast(table.value+NeighborTable.rows.offset,c.POINTER(Neighbor))
            for i in range(count):
                row=rows[i]
                if row.address.family==socket.AF_INET and row.state in {2,3,4,5,6}:
                    neighbors.append({'IPAddress':socket.inet_ntoa(bytes(row.address.raw[4:8])),'InterfaceIndex':row.index,'State':{2:'Probe',3:'Delay',4:'Stale',5:'Reachable',6:'Permanent'}[row.state]})
        finally:api.FreeMibTable(table)
    return {'items':items,'neighbors':neighbors}
