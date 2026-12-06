interface PaginationBarProps {
  id?: string;
  infoId: string;
  prevId: string;
  nextId: string;
  limit: number;
  offset: number;
  total: number;
  itemCount: number;
  onPrev: () => void;
  onNext: () => void;
}

export function PaginationBar({
  id,
  infoId,
  prevId,
  nextId,
  limit,
  offset,
  total,
  itemCount,
  onPrev,
  onNext,
}: PaginationBarProps) {
  const infoText =
    total === 0 || itemCount === 0
      ? `Showing 0 of ${total}`
      : `Showing ${offset + 1} to ${Math.min(offset + itemCount, total)} of ${total}`;

  return (
    <div className="pagination-bar" id={id}>
      <span className="pagination-meta num" id={infoId}>
        {infoText}
      </span>
      <div className="pagination-buttons">
        <button
          type="button"
          className="btn btn-secondary"
          id={prevId}
          disabled={offset <= 0}
          onClick={onPrev}
        >
          Previous
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          id={nextId}
          disabled={offset + limit >= total}
          onClick={onNext}
        >
          Next
        </button>
      </div>
    </div>
  );
}
