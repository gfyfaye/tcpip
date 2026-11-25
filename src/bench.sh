for size in 10 100 500 1000 1400; do
  payload=$(head -c $size /dev/zero | tr '\0' 'a')   # a string of 'a's, $size long
  for i in $(seq 1000); do
    echo -n "$payload" > /dev/udp/10.0.0.5/9000
  done
done
