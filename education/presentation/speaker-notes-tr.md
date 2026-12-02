# Türkçe konuşmacı notları

## 1. Defensive Rootkit & Reverse Engineering Lab

Bu sunumun sorusu, zararsız bir girdiden izlenebilir bir adli sonuca nasıl ulaşılacağıdır.

Kaynak: Technical booklet, Part 11.

## 2. Why evidence needs a chain

Özgün akademik çalışma motivasyondu. Yeni laboratuvarın girdileri ve kodu bağımsızdır.

Kaynak: README and threat model.

## 3. Rootkit and virus describe different properties

Bir dosyanın üst verisinin normal görünmesi yürütme davranışına ilişkin güvence vermez.

Kaynak: MITRE ATT&CK T1014.

## 4. Trust depends on where you observe

Bu katmanları savunma bakış açısıyla açıklayın. Kurulum veya gizlenme yöntemlerine girmeyin.

Kaynak: MITRE ATT&CK T1014.

## 5. The lab restricts inputs and execution

Windows Job Object doğrulandı. POSIX çalışma zamanı ve işletim sistemi düzeyinde ağ izolasyonu bekliyor.

Kaynak: Threat model and Part 10 matrix.

## 6. A native reader feeds Python analysis

Yardımcı yürütülebilir dosya sabit konumdan çağrılır. Boyut ve şema doğrulaması ayrı katmanlardır.

Kaynak: Architecture and native integration flow.

## 7. PE structure and file identity

RVA ile dosya ofsetini ayırın. SHA-256 kaynağın gerçek dünyadaki geçmişini kurmaz.

Kaynak: Microsoft PE Format and Part 03 evidence.

## 8. File patterns and event rules use separate inputs

Eğitim kuralları sabit örnekleri işler. Canlı uç nokta verisi toplanmaz.

Kaynak: Rule support documentation.

## 9. Correlation adds scope to an observation

T1014 eşlemesini bir sınıflandırma örneği olarak anlatın. Gerçek ihlal çıkarımı yapılmaz.

Kaynak: MITRE ATT&CK T1014 and Part 11 report.

## 10. Ghidra shows two builds of the same worksheet

Boyut farkı derleyici, hata ayıklama ve bağlayıcı seçimlerinin birleşimidir. Decompiler çıktısı kaynak C++ değildir.

Kaynak: Part 08 canonical Debug/Release JSON.

## 11. A UTC timeline preserves untimed evidence

Bu sayılar yeni Part 11 çalıştırmasına aittir. Part 09 örneği ayrı tutulur.

Kaynak: Part 11 report and timeline.

## 12. One model produces JSON and HTML

HTML görüşü güvenli kaçışlama ve aynı modelden yeniden oluşturma ile doğrulandı. Değişken işlem zamanları ayrı alanlardadır.

Kaynak: Part 11 demo-validation.json.

## 13. Validation records define what passed

Sayıların farklı çalıştırmalar ve kapsamlar olduğunu belirtin. Linux CTest çalıştırılmadı.

Kaynak: Part 10 matrix and Part 11 demo validation.

## 14. Holdout outcomes match classroom labels

Precision, recall ve F1 ikili sonuçlarda 1,00. Veri küçük ve sentetiktir. Sonucu gerçek dünya performansına genellemeyin.

Kaynak: Frozen Part 10 holdout results.

## 15. Coverage applies to the measured process

Kapsam, testin yürüttüğü kodu anlatır. Güvenliğin kanıtı değildir. Linux ve C++ dal kapsamı ölçülmedi.

Kaynak: Part 10 Python and C++ coverage.

## 16. Startup is included in every benchmark

Veriler 12 işlem için üçer ölçümden alınmıştır. Tepe bellek ve ölçek ölçülmedi.

Kaynak: Part 10 performance and CycloneDX evidence.

## 17. The release gate remains closed

Hosted CI çalıştırılmadı. Ghidra GUI ekran görüntüsü engelli. Debugger ve fiilî Volatility çalıştırılmadı.

Kaynak: Part 10 acceptance matrix and release readiness.

## 18. The result is a reproducible classroom case

Kapanışta rapor paketini ve doğrulama komutunu gösterin. Projenin eğitim sınırını ve yayımlama durumunu koruyun.

Kaynak: Technical references and claim-evidence matrix.
