import sys
url=sys.argv[1]; out=sys.argv[2]
open(out,"w").write('<!doctype html><body><iframe src="%s" width=100 height=50></iframe></body>'%url)
