"""Send the callback to the CallbackActivity of flutter_web_auth_2.

This makes the negative control of run.mjs: the setup that flutter_web_auth_2
documents and flutter/README.md warns against.
"""

import re
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as file:
    manifest = file.read()

link_filter = re.compile(
    r"<intent-filter>(?:(?!</intent-filter>).)*android\.intent\.action\.VIEW.*?</intent-filter>",
    re.DOTALL,
)
[found] = link_filter.findall(manifest)
manifest = manifest.replace(found, "", 1).replace(
    "</application>",
    '<activity android:name="com.linusu.flutter_web_auth_2.CallbackActivity"'
    ' android:exported="true">' + found + "</activity></application>",
    1,
)

with open(path, "w", encoding="utf-8") as file:
    file.write(manifest)
