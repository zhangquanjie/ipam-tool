import glob

for filepath in glob.glob('templates/*.html'):
    # 1. 以纯二进制方式读取，避免系统自动解码报错
    with open(filepath, 'rb') as f:
        raw_bytes = f.read()
    
    try:
        # 尝试标准 UTF-8
        content = raw_bytes.decode('utf-8')
    except UnicodeDecodeError:
        try:
            # 尝试最宽泛的中文编码 GB18030 (兼容GBK且不易报错)
            content = raw_bytes.decode('gb18030')
        except UnicodeDecodeError:
            # 终极暴力手段：强制当做 UTF-8 读取，遇到坏死字节直接忽略/替换
            content = raw_bytes.decode('utf-8', errors='replace')
    
    # 2. 强行以标准 UTF-8 覆盖写回
    with open(filepath, 'w', encoding='utf-8') as f:
        f.write(content)
    
    print("Cleaned and fixed: " + filepath)

print("All templates successfully converted to UTF-8!")
