import { EyeIcon, EyeOffIcon, PaperclipIcon, XIcon } from 'lucide-react';
import { InputGroupAddon, InputGroupButton } from './ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip';

export default function DtKeySectionPrivateKeyActions({
  hasValue,
  visible,
  disabled,
  onToggleVisible,
  onClear,
  onLoadFile,
}: {
  hasValue: boolean;
  visible: boolean;
  disabled: boolean;
  onToggleVisible: () => void;
  onClear: () => void;
  onLoadFile: () => void;
}) {
  const visibilityLabel = visible ? 'Hide private key' : 'Show private key';

  return (
    <InputGroupAddon align="inline-end" className="gap-0">
      {hasValue ? (
        <>
          <Tooltip>
            <TooltipTrigger
              aria-label={visibilityLabel}
              aria-pressed={visible}
              render={<InputGroupButton size="icon-xs" disabled={disabled} />}
              onClick={onToggleVisible}
            >
              {visible ? <EyeOffIcon aria-hidden="true" /> : <EyeIcon aria-hidden="true" />}
            </TooltipTrigger>
            <TooltipContent side="top">{visibilityLabel}</TooltipContent>
          </Tooltip>
          <Tooltip>
            <TooltipTrigger
              aria-label="Clear private key"
              render={<InputGroupButton size="icon-xs" disabled={disabled} />}
              onClick={onClear}
            >
              <XIcon aria-hidden="true" />
            </TooltipTrigger>
            <TooltipContent side="top">Clear private key</TooltipContent>
          </Tooltip>
        </>
      ) : null}
      <Tooltip>
        <TooltipTrigger
          aria-label="Load private key from file"
          render={<InputGroupButton size="icon-xs" disabled={disabled} />}
          onClick={onLoadFile}
        >
          <PaperclipIcon aria-hidden="true" />
        </TooltipTrigger>
        <TooltipContent side="top">Load .pem file</TooltipContent>
      </Tooltip>
    </InputGroupAddon>
  );
}
