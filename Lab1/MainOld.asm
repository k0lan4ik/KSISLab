format PE Console

entry WinMain
use32
include 'win32w.inc'
include 'macro/proc32.inc'
include 'macro/struct.inc'

HEAP_ZERO_MEMORY = 8

AF_UNSPEC = 0
AF_INET   = 2
AF_INET6  = 23

struct IP_ADDR_STRING
     Next      dd ?
     IpAddress db 16 dup (?)
     IpMask    db 16 dup (?)
     Context   dd ?
ends

struct IP_ADAPTER_INFO
     Next                dd ?
     ComboIndex          dd ?
     AdapterName         db 260 dup (?)
     Description         db 132 dup (?)
     AddressLength       dd ?
     Address             db 8   dup (?)
     Index               dd ?
     Type                dd ?
     DhcpEnabled         dd ?
     CurrentIpAddress    dd ?
     IpAddressList       IP_ADDR_STRING
     GatewayList         IP_ADDR_STRING
     DhcpServer          IP_ADDR_STRING
     HaveWins            db ?
     PrimaryWinsServer   IP_ADDR_STRING
     SecondaryWinsServer IP_ADDR_STRING
     LeaseObtained       dd ?
     LeaseExpires        dd ?
ends

section '.code' code readable writeable executable

proc WinMain
        invoke  GetStdHandle, STD_OUTPUT_HANDLE
        mov     [hStdOut], eax

        invoke  GetStdHandle, STD_INPUT_HANDLE
        mov     [hStdIn], eax

        invoke  WSAStartup, 0202h, wsadata

        invoke  GetAdaptersInfo, pAddresses, bufSize
        test    eax, eax
        jnz     .Exit

        invoke  WriteConsoleW, [hStdOut], msgSelect, 26, NULL, NULL

        mov     esi, pAddresses
        xor     ebx, ebx    
.ListLoop:
        test    esi, esi
        jz      .AskInput
    
        inc     ebx
        stdcall PrintInt, ebx
        invoke  WriteConsoleW, [hStdOut], msgSpace, 1, NULL, NULL
    
        lea     eax, [esi + IP_ADAPTER_INFO.Description]
        stdcall PrintSting, eax, -1, 0
        invoke  WriteConsoleW, [hStdOut], msgCrlf, 2, NULL, NULL
    
        mov     esi, [esi + IP_ADAPTER_INFO.Next]
        jmp     .ListLoop

.AskInput:
        invoke  ReadConsoleW, [hStdIn], tempBuf, 10, bytesRead, NULL
        movzx   eax, word [tempBuf]
        sub     eax, '0'
        mov     [selectedIdx], eax

        mov     esi, pAddresses
        xor     ecx, ecx
.FindLoop:
        test    esi, esi
        jz      .Exit
        inc     ecx
        cmp     ecx, [selectedIdx]
        je      .StartScan
        mov     esi, [esi + IP_ADAPTER_INFO.Next]
        jmp     .FindLoop

.StartScan:
        test    esi, esi
        jz      .Exit

        invoke  WriteConsoleW, [hStdOut], msgHeader, 11, NULL, NULL
        lea     eax, [esi + IP_ADAPTER_INFO.Description]
        stdcall PrintSting, eax, -1, 0
        
        invoke  WriteConsoleW, [hStdOut], msgIp, 7, NULL, NULL
        lea     eax, [esi + IP_ADAPTER_INFO.IpAddressList.IpAddress]
        stdcall PrintSting, eax, -1, 0
        
        invoke  WriteConsoleW, [hStdOut], msgMask, 7, NULL, NULL
        lea     eax, [esi + IP_ADAPTER_INFO.IpAddressList.IpMask]
        stdcall PrintSting, eax, -1, 0
        invoke  WriteConsoleW, [hStdOut], msgBracketCl, 3, NULL, NULL

        lea     eax, [esi + IP_ADAPTER_INFO.IpAddressList.IpAddress]
        invoke  inet_addr, eax
        mov     ebx, eax

        lea     eax, [esi + IP_ADAPTER_INFO.IpAddressList.IpMask]
        invoke  inet_addr, eax
        mov     edi, eax
        
        mov     ebp, ebx
        and     ebp, edi

        mov     edx, edi
        not     edx        
        bswap   edx

        test    edx, edx
        jz      .SkipAdapter

        mov     ecx, 1
.ScanLoop:      
        push    ecx edx

        mov     eax, ecx
        bswap   eax      
        add     eax, ebp

        push    eax
        mov     [currMacLen], 6
        invoke  SendARP, eax, 0, currMac, currMacLen
        test    eax, eax
        jnz     .SkipNode

        invoke  WriteConsoleW, [hStdOut], msgNode, 9, NULL, NULL
        
        pop     eax        
        push    eax
        invoke  inet_ntoa, eax
        stdcall PrintSting, eax, -1, 0

        invoke  WriteConsoleW, [hStdOut], msgMac, 8, NULL, NULL
        stdcall PrintMAC

        invoke  WriteConsoleW, [hStdOut], msgName, 8, NULL, NULL

        xor     eax, eax
        test    eax, eax
        jz      .NoName

        stdcall PrintSting, [eax], -1, 0
        jmp     .NodeDone
.NoName:
        invoke  WriteConsoleW, [hStdOut], msgUnknown, 9, 0, 0
.NodeDone:
        invoke  WriteConsoleW, [hStdOut], msgCrlf, 2, 0, 0
        jmp     .NodeNext

.SkipNode:
.NodeNext:
        pop     eax
        pop     edx ecx
        inc     ecx
        cmp     ecx, edx
        jl      .ScanLoop

.SkipAdapter:

.Exit:
        invoke  WSACleanup
        invoke  ExitProcess, 0  
endp

proc PrintInt uses ebx, Value
    mov     eax, [Value]
    add     eax, '0'
    mov     [tempBuf], ax
    invoke  WriteConsoleW, [hStdOut], tempBuf, 1, NULL, NULL
    ret
endp

proc PrintSting uses edi, ptrStr, maxLen, isW
        mov     edi, [ptrStr]
        mov     ecx, [maxLen]
        xor     eax, eax
        cmp     [isW], 1
        jne     @F
        repne scasw
        jmp     .W
@@:    
        repne scasb
.W:
        mov     eax, [maxLen]
        sub     eax, ecx
        xchg    eax, ecx

        mov     eax, [ptrStr]
        cmp     [isW], 1
        jne     @F
        invoke  WriteConsoleW, [hStdOut], eax, ecx, NULL, NULL
        jmp     .EndProc
@@:
        invoke  WriteConsoleA, [hStdOut], eax, ecx, NULL, NULL

.EndProc:
        ret
endp

proc PrintMAC uses ebx edi
        mov     edi, tempMac
        xor     ebx, ebx
.LoopMac:
        add     edi, 2
        mov     dl, [currMac + ebx]
        mov     ecx, 2          
@@:    
        rol     dl, 4          
        mov     al, dl          
        and     al, 0Fh        
        cmp     al, 0Ah        
        sbb     al, 69h        
        das                           
        xor     ah, ah      
        stosw                  
        loop    @B
        inc     ebx
        cmp     ebx, 6  
        jne     .LoopMac

        invoke  WriteConsoleW, [hStdOut], tempMac, 19, NULL, NULL
        ret
endp

section '.data' data readable writeable
        hStdOut         dd ?
        hStdIn          dd ?
        pAddresses      db 15360 dup (0)
        bufSize         dd 15360
        bytesRead       dd ?
        selectedIdx     dd ?
        tempBuf         dw 10 dup (0)
        
        currMac         db 6 dup (0)
        currMacLen      dd 6
        
        msgHeader       du 10,'Interface: ',0
        msgIp           du ' [IP: ',0
        msgMask         du ' Mask: ',0
        msgBracketCl    du ']',13,10,0
        msgNode         du '  -> IP: ',0
        msgMac          du ' | MAC: ',0
        msgName         du ' | Name: ',0
        msgCrlf         du 13,10,0
        msgSep          du ':',0
        msgDash         du '-',0
        msgSpace        du ' ',0
        msgUnknown      du '<unknown>',0
        tempMac         du '<', 0, 0, '-', 0, 0, '-', 0, 0, '-', 0, 0, '-', 0, 0, '-', 0, 0, '>'
        msgSelect       du 10,'Select interface to scan:',13,10,0

        wsadata         WSADATA

section '.idata' data import readable
        library kernel32, 'kernel32.dll', \
                ws2_32,   'ws2_32.dll', \
                iphlpapi, 'iphlpapi.dll', \
                user32,   'user32.dll'

        include 'api/kernel32.inc'

        import ws2_32, \
               WSAStartup, 'WSAStartup', \
               WSACleanup, 'WSACleanup', \
               inet_addr, 'inet_addr', \
               inet_ntoa, 'inet_ntoa', \
               gethostbyaddr, 'gethostbyaddr'

        import iphlpapi, \
               GetAdaptersInfo, 'GetAdaptersInfo', \
               SendARP, 'SendARP'