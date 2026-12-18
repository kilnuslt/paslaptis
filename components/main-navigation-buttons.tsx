import { Button } from './ui/button';

interface Props {
  back: () => void;
  next: () => void;
  disabled: boolean;
}

export default function MainNavigationButtons({ back, next, disabled }: Props) {
  return (
    <div className="flex gap-sm">
      <Button type="button" onClick={back} variant="ghost">
        Back
      </Button>
      <Button
        type="submit"
        className="grow"
        disabled={disabled}
        variant="secondary"
        onClick={() => next()}
      >
        Next
      </Button>
    </div>
  );
}
