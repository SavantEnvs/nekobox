// Leak detection is not the bug class this integration fuzzes for (ASan's memory-safety checks
// and UBSan are), so LeakSanitizer is switched off at build time for every target.
extern "C" int __lsan_is_turned_off() { return 1; }
