import re, sys

pattern = re.compile(r'(?P<ip>.*?) - - \[(?P<time>.*?)\] "(?P<url>.*?)" (?P<status>.*?) (?P<bytes>.*?) "(?P<referer>.*?)" "(?P<ua>.*?)"')
logs = [
    'access.log',
    'access.log-20250702',
    'access.log-20250703',
    'access.log-20250704',
    'access.log-20250705',
]

# 输出每个IP的总请求次数
class UniqueIPCountParser:
    collect = dict()
    
    def parse_line(this, line):
        match = pattern.match(line)
        if match:
            if match.group("ip") in this.collect:
                this.collect[match.group("ip")] += 1
            else:
                this.collect[match.group("ip")] = 1
        else:
            print("[x]", line, file=sys.stderr)

    def parse(this, logs):
        for log in logs:
            with open(log, mode="r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        line = line.lower() # 转小写
                        this.parse_line(line)
        for ip in this.collect.keys():
            count = this.collect[ip]
            print(f"{ip}\t{count}")

# 查找巨大响应
class FindBigResponseParser:
    
    def parse_line(this, line):
        match = pattern.match(line)
        if match:
            if int(match.group("bytes")) > 500000:
                print("[+]", line)
        else:
            print("[x]", line, file=sys.stderr)

    def parse(this, logs):
        for log in logs:
            with open(log, mode="r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        line = line.lower() # 转小写
                        this.parse_line(line)

# 查找上传文件请求
class FindUploadParser:
    
    def parse_line(this, line):
        match = pattern.match(line)
        if match:
            if "upload" in match.group("url") \
                and ".css" not in match.group("url") \
                and int(match.group("status")) != 404:
                print("[+]", line)
        else:
            print("[x]", line, file=sys.stderr)

    def parse(this, logs):
        for log in logs:
            with open(log, mode="r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        line = line.lower() # 转小写
                        this.parse_line(line)

# 查找webshell后缀请求
class FindWebshellSuffixParser:
    
    def parse_line(this, line):
        match = pattern.match(line)
        if match:
            if ".asp" in match.group("url") \
                and ".aspx" in match.group("url") \
                and ".asmx" in match.group("url") \
                and ".php" in match.group("url") \
                and ".jsp" in match.group("url") \
                and ".jspx" in match.group("url") \
                and int(match.group("status")) != 404:
                print("[+]", line)
            elif ".ico" in match.group("url") and "post" in match.group("url"): # 有些工具默认的内存马路径是 favicon.ico
                print("[+]", line)
        else:
            print("[x]", line, file=sys.stderr)

    def parse(this, logs):
        for log in logs:
            with open(log, mode="r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        line = line.lower() # 转小写
                        this.parse_line(line)

# 查找特定UA请求
class FindSpecificUAParser:
    
    def parse_line(this, line):
        match = pattern.match(line)
        if match:
            godzilla_ua = "firefox/84.0" # 哥斯拉 "mozilla/5.0 (windows nt 10.0; win64; x64; rv:84.0) gecko/20100101 firefox/84.0"
            godzillatz_ua = "chrome/98.0.4758.102" # 哥斯拉特战版 "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/98.0.4758.102 safari/537.36"
            behinder3_ua = "chrome/89.0.4389.114" # 冰蝎3.0 "mozilla/5.0 (macintosh; intel mac os x 11_2_3) applewebkit/537.36 (khtml, like gecko) chrome/89.0.4389.114 safari/537.36"
            if godzilla_ua in match.group("ua") \
                and godzillatz_ua in match.group("ua") \
                and behinder3_ua in match.group("ua") \
                and int(match.group("status")) != 404:
                print("[+]", line)
        else:
            print("[x]", line, file=sys.stderr)

    def parse(this, logs):
        for log in logs:
            with open(log, mode="r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        line = line.lower() # 转小写
                        this.parse_line(line)

if __name__ == '__main__':
    parser = FindSpecificUAParser()
    parser.parse(logs)
