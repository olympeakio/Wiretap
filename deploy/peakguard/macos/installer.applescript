-- PeakGuard Kurulum (macOS) — DMG içindeki kurulum uygulaması.
-- Cihaz adresini sorar, yönetici parolasını macOS'un kendi penceresiyle ister ve
-- Contents/Resources/payload/install-peakguard.sh'yi çalıştırır. Bağımlılık gerekmez (libpcap macOS'ta var).
on run
	set payload to (POSIX path of (path to me)) & "Contents/Resources/payload/"
	set prompt to "NOC panelinde Güvenlik Olayları › Uç cihazlar › Uç cihaz ekle ile aldığınız cihaz adresini yapıştırın." & return & return & "Güncelleme yapıyorsanız boş bırakabilirsiniz; önceki adres kullanılır."
	try
		set r to display dialog prompt default answer "" with title "PeakGuard Kurulum" buttons {"Vazgeç", "Kur"} default button "Kur" cancel button "Vazgeç" with icon note
	on error number -128
		return
	end try
	set u to text returned of r
	set cmd to "sh " & quoted form of (payload & "install-peakguard.sh") & " --ui " & quoted form of (payload & "PeakGuard.zip")
	if u is not "" then set cmd to cmd & " " & quoted form of u
	try
		set out to do shell script cmd with administrator privileges with prompt "PeakGuard kurulumu yönetici izni istiyor."
		set tailLines to my lastLines(out, 4)
		display dialog "PeakGuard kuruldu." & return & return & tailLines with title "PeakGuard Kurulum" buttons {"Tamam"} default button "Tamam" with icon note
	on error errMsg number errNum
		if errNum is -128 then return
		display dialog "Kurulum tamamlanamadı:" & return & return & errMsg with title "PeakGuard Kurulum" buttons {"Tamam"} default button "Tamam" with icon stop
	end try
end run

on lastLines(t, n)
	set ps to paragraphs of t
	set c to count of ps
	if c ≤ n then return t
	set AppleScript's text item delimiters to return
	set s to (items (c - n + 1) thru c of ps) as text
	set AppleScript's text item delimiters to ""
	return s
end lastLines
