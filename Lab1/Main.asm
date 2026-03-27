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

	struct RTL_CRITICAL_SECTION
	DebugInfo      dd ?
	LockCount      dd ?
	RecursionCount dd ?
	OwningThread   dd ?
	LockSemaphore  dd ?
	SpinCount      dd ?
	ends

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
		invoke  GetProcessHeap
		mov     [hProcHeap], eax
		
		invoke  GetStdHandle, STD_OUTPUT_HANDLE
		mov     [hStdOut], eax

		invoke  GetStdHandle, STD_INPUT_HANDLE
		mov     [hStdIn], eax

		invoke  WSAStartup, 0202h, wsadata

		invoke  GetAdaptersInfo, pAddresses, bufSize
		test    eax, eax
		jnz     .Exit

		invoke  WriteConsoleW, [hStdOut], msgSelect, 28, NULL, NULL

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

          invoke  WriteConsoleW, [hStdOut], msgIp, 6, NULL, NULL

          lea     eax, [esi + IP_ADAPTER_INFO.IpAddressList.IpAddress]
          stdcall PrintSting, eax, -1, 0

          invoke  WriteConsoleW, [hStdOut], msgMask, 7, NULL, NULL

          lea     eax, [esi + IP_ADAPTER_INFO.IpAddressList.IpMask]
          stdcall PrintSting, eax, -1, 0

          invoke  WriteConsoleW, [hStdOut], msgBracketCl, 3, NULL, NULL
     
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

		invoke InitializeCriticalSection, csConsole
		invoke CreateSemaphore, NULL, 128, 128, NULL 
		mov [hSemaphore], eax

		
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
		jz      .Cleanup

		mov     ecx, 1
	.ScanLoop:      
		push    ecx edx ecx

		
		invoke WaitForSingleObject, [hSemaphore], -1

		pop		ecx
		mov     eax, ecx
		bswap   eax      
		add     eax, ebp

		lock inc [threadCount]
		invoke CreateThread, NULL, 0, ScanThread, eax, 0, threadID
		test eax, eax
		jnz .ThreadOk
		
		lock dec [threadCount]
		invoke ReleaseSemaphore, [hSemaphore], 1, NULL
		jmp .NextIter

	.ThreadOk:
		invoke CloseHandle, eax

	.NextIter:
		pop edx ecx
		inc ecx
		cmp ecx, edx
		jl .ScanLoop
	
	.WaitThreads:
		cmp [threadCount], 0
		je .Cleanup
		invoke WaitForSingleObject, [hSemaphore], -1
		invoke Sleep, 100
		jmp .WaitThreads
	
	.Cleanup:
		invoke CloseHandle, [hSemaphore]
		invoke DeleteCriticalSection, csConsole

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

	proc ScanThread uses ebx esi edi, lpIP
	local mLen:DWORD, mBuf[8]:BYTE, outStr[20]:WORD

	mov [mLen], 6
	lea eax, [mLen]
	lea edx, [mBuf]
	
	invoke SendARP, [lpIP], 0, edx, eax
	test eax, eax
	jnz .Done 


	lea   eax, [mBuf]
	lea   edx, [outStr]
	stdcall PrintMAC, eax, edx

	invoke EnterCriticalSection, csConsole
	invoke WriteConsoleW, [hStdOut], msgNode, 9, NULL, NULL
	
	invoke inet_ntoa, [lpIP]
	stdcall PrintSting, eax, -1, 0
	
	invoke WriteConsoleW, [hStdOut], msgMac, 8, NULL, NULL
	lea   eax, [outStr]
	invoke WriteConsoleW, [hStdOut], eax, 17, NULL, NULL 
	invoke WriteConsoleW, [hStdOut], msgCrlf, 2, NULL, NULL
	invoke LeaveCriticalSection, csConsole

	.Done:
	

	invoke ReleaseSemaphore, [hSemaphore], 1, NULL
	lock dec [threadCount]
	ret
endp

	proc PrintMAC uses ebx edi esi, pMac, pOutBuf
	mov edi, [pOutBuf]
	mov esi, [pMac]
	xor ebx, ebx
	.LoopMac:
	mov  dl, [esi + ebx]
	mov  ecx, 2          
	@@:     
	rol  dl, 4          
	mov  al, dl          
	and  al, 0Fh        
	cmp  al, 0Ah        
	sbb  al, 69h        
	das                 
	xor  ah, ah      
	stosw             
	loop @B

	inc  ebx
	cmp  ebx, 6  
	je   .End
	mov  ax, '-'        
	stosw
	jmp  .LoopMac
	.End:
	ret
	endp


	section '.data' data readable writeable
		hProcHeap       dd ?
		hStdOut         dd ?
		hStdIn          dd ?
		pAddresses      db 15360 dup (0)
		bufSize         dd 15360
		bytesRead       dd ?
		selectedIdx     dd ?
		tempBuf         dw 10 dup (0)
		
		threadID     dd ?
		threadCount  dd 0
		hSemaphore   dd ?
		csConsole      RTL_CRITICAL_SECTION
		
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