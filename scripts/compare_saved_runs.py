"""Compare two saved live scans locally, without AWS credentials or API calls."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.comparison_reporter import export_comparison

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before',required=True,type=Path)
    parser.add_argument('--after',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    try:
        print(export_comparison(args.before,args.after,args.output))
    except (ValueError,KeyError,OSError) as exc:
        parser.exit(2,f'Cannot export comparison: {exc}\n')

if __name__=='__main__':main()
