'use client';

import * as React from 'react';
import { tabs } from '@ui-sdk/core/tabs';
import { createParts } from '@ui-sdk/react/primitive';
import { cn } from '@/lib/utils'; // or your cn helper

// ---------------------------------------------------------------------------
// UI SDK Tabs primitive → parts (gives us selection + keyboard + ARIA for free)
// ---------------------------------------------------------------------------
const {
  Root: TabsRoot,
  List: TabsList,
  Tab: TabsTab,
  Panel: TabsPanel,
} = createParts(tabs, {
  root: 'div',
  list: 'div',
  tab: 'button',
  panel: 'div',
});

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------
type StepperOrientation = 'horizontal' | 'vertical';
type StepState = 'active' | 'completed' | 'inactive' | 'loading';

type StepIndicators = {
  active?: React.ReactNode;
  completed?: React.ReactNode;
  inactive?: React.ReactNode;
  loading?: React.ReactNode;
};

interface StepperContextValue {
  activeStep: number;
  orientation: StepperOrientation;
  indicators: StepIndicators;
}

const StepperContext = React.createContext<StepperContextValue | null>(null);

function useStepper() {
  const ctx = React.useContext(StepperContext);
  if (!ctx) throw new Error('useStepper must be used within a Stepper');
  return ctx;
}

// ---------------------------------------------------------------------------
// Root
// ---------------------------------------------------------------------------
interface StepperProps extends Omit<
  React.ComponentProps<typeof TabsRoot>,
  'defaultValue' | 'value' | 'onValueChange'
> {
  defaultValue?: number;
  value?: number;
  onValueChange?: (value: number) => void;
  orientation?: StepperOrientation;
  indicators?: StepIndicators;
}

function Stepper({
  defaultValue = 1,
  value,
  onValueChange,
  orientation = 'horizontal',
  indicators = {},
  className,
  children,
  ...props
}: StepperProps) {
  const stringDefault = defaultValue != null ? String(defaultValue) : undefined;
  const stringValue = value != null ? String(value) : undefined;

  return (
    <StepperContext.Provider
      value={{
        activeStep: value ?? defaultValue,
        orientation,
        indicators,
      }}
    >
      <TabsRoot
        defaultValue={stringDefault}
        value={stringValue}
        onValueChange={(v) => onValueChange?.(Number(v))}
        orientation={orientation}
        className={cn('w-full', className)}
        data-slot="stepper"
        data-orientation={orientation}
        {...props}
      >
        {children}
      </TabsRoot>
    </StepperContext.Provider>
  );
}

// ---------------------------------------------------------------------------
// Nav (maps to TabsList)
// ---------------------------------------------------------------------------
function StepperNav({ className, children, ...props }: React.ComponentProps<typeof TabsList>) {
  const { orientation } = useStepper();

  return (
    <TabsList
      data-slot="stepper-nav"
      data-orientation={orientation}
      className={cn(
        'group/stepper-nav inline-flex',
        'data-[orientation=horizontal]:w-full data-[orientation=horizontal]:flex-row',
        'data-[orientation=vertical]:flex-col',
        className,
      )}
      {...props}
    >
      {children}
    </TabsList>
  );
}

// ---------------------------------------------------------------------------
// Item (visual wrapper around a step)
// ---------------------------------------------------------------------------
interface StepperItemProps extends React.HTMLAttributes<HTMLDivElement> {
  step: number;
  completed?: boolean;
  disabled?: boolean;
  loading?: boolean;
}

function StepperItem({
  step,
  completed = false,
  disabled = false,
  loading = false,
  className,
  children,
  ...props
}: StepperItemProps) {
  const { activeStep } = useStepper();

  const state: StepState =
    completed || step < activeStep ? 'completed' : activeStep === step ? 'active' : 'inactive';

  const isLoading = loading && step === activeStep;

  return (
    <div
      data-slot="stepper-item"
      data-state={state}
      data-loading={isLoading ? '' : undefined}
      className={cn(
        'group/step flex items-center justify-center not-last:flex-1',
        'group-data-[orientation=horizontal]/stepper-nav:flex-row',
        'group-data-[orientation=vertical]/stepper-nav:flex-col',
        className,
      )}
      {...props}
    >
      {children}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Trigger (maps to TabsTab)
// ---------------------------------------------------------------------------
interface StepperTriggerProps extends Omit<React.ComponentProps<typeof TabsTab>, 'value'> {
  step?: number; // optional if nested inside StepperItem
}

function StepperTrigger({
  step: stepProp,
  className,
  children,
  disabled,
  ...props
}: StepperTriggerProps) {
  // Prefer explicit prop; fall back to reading from parent item if you add context later
  const step = stepProp;
  if (step == null) {
    throw new Error('StepperTrigger needs a `step` prop');
  }

  return (
    <TabsTab
      value={String(step)}
      disabled={disabled}
      data-slot="stepper-trigger"
      className={cn(
        'inline-flex cursor-pointer items-center gap-2.5 rounded-full outline-none',
        'focus-visible:border-ring focus-visible:ring-ring/50 focus-visible:z-10 focus-visible:ring-3',
        'disabled:pointer-events-none disabled:opacity-60',
        className,
      )}
      {...props}
    >
      {children}
    </TabsTab>
  );
}

// ---------------------------------------------------------------------------
// Indicator
// ---------------------------------------------------------------------------
function StepperIndicator({ children, className, ...props }: React.ComponentProps<'div'>) {
  const { indicators } = useStepper();

  return (
    <div
      data-slot="stepper-indicator"
      className={cn(
        'relative flex size-6 shrink-0 items-center justify-center overflow-hidden rounded-full text-xs',
        'border-background bg-accent text-accent-foreground',
        'data-[state=completed]:bg-primary data-[state=completed]:text-primary-foreground',
        'data-[state=active]:bg-primary data-[state=active]:text-primary-foreground',
        className,
      )}
      {...props}
    >
      <div className="absolute">{children}</div>
    </div>
  );
}

function StepperSeparator({ className, ...props }: React.ComponentProps<'div'>) {
  return (
    <div
      data-slot="stepper-separator"
      className={cn(
        'bg-muted m-0.5',
        'group-data-[orientation=horizontal]/stepper-nav:h-0.5 group-data-[orientation=horizontal]/stepper-nav:flex-1',
        'group-data-[orientation=vertical]/stepper-nav:h-12 group-data-[orientation=vertical]/stepper-nav:w-0.5',
        className,
      )}
      {...props}
    />
  );
}

function StepperTitle({ className, ...props }: React.ComponentProps<'h3'>) {
  return (
    <h3
      data-slot="stepper-title"
      className={cn('text-sm font-medium leading-none', className)}
      {...props}
    />
  );
}

function StepperDescription({ className, ...props }: React.ComponentProps<'div'>) {
  return (
    <div
      data-slot="stepper-description"
      className={cn('text-muted-foreground text-sm', className)}
      {...props}
    />
  );
}

function StepperPanel({ className, ...props }: React.ComponentProps<'div'>) {
  return <div data-slot="stepper-panel" className={cn('w-full', className)} {...props} />;
}

interface StepperContentProps extends Omit<React.ComponentProps<typeof TabsPanel>, 'value'> {
  value: number;
  forceMount?: boolean;
}

function StepperContent({ value, forceMount, className, children, ...props }: StepperContentProps) {
  return (
    <TabsPanel
      value={String(value)}
      keepMounted={forceMount}
      data-slot="stepper-content"
      className={cn('w-full', className)}
      {...props}
    >
      {children}
    </TabsPanel>
  );
}

export {
  Stepper,
  StepperNav,
  StepperItem,
  StepperTrigger,
  StepperIndicator,
  StepperSeparator,
  StepperTitle,
  StepperDescription,
  StepperPanel,
  StepperContent,
};
